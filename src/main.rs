mod access;
mod accounts;
mod blocking;
mod bounded;
mod content;
mod drafts;
mod engine;
mod groups;
mod hosting;
mod headers;
mod html;
mod sharing_directory;
mod folders;
mod imap;
mod invite;
mod messages;
mod mime;
mod net;
mod pool;
mod preferences;
mod proxy;
mod routing;
mod rules;
mod scheduling;
mod secret;
mod send;
mod background;
mod settings;
mod smtp;
mod storage;
mod sync;
mod turns;

use std::{fs, net::SocketAddr, path::Path, sync::Arc};
use anyhow::{Context, Result, ensure};
use axum::{Json, Router, extract::{DefaultBodyLimit, State}, http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response}, routing::{get, post}};
use axum_server::tls_rustls::RustlsConfig;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use fuzzypeanut_sdk::{Client, ResourceReference};
use ring::signature::Ed25519KeyPair;
use rustls::{RootCertStore, ServerConfig, pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::WebPkiClientVerifier};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::{PgConnectOptions, PgPoolOptions, PgSslMode}};
use uuid::Uuid;

pub const PLUGIN: &str = "org.fuzzypeanut.mail";
pub const ACTION: &str = "org.fuzzypeanut.mail.mailbox";
pub const PREFIX: &str = "/api/v1/plugins/org.fuzzypeanut.mail";
const BUNDLE: &str = "/run/fp/workload";
/// Operator-approved inputs delivered by the deployment controller for the manifest's
/// `secretRefs: [mail-credential-key]` and `egressProfiles: [mail-destinations]`.
const CREDENTIAL_KEY: &str = "/run/fp/application/secrets/mail-credential-key";
const DESTINATIONS: &str = "/run/fp/application/egress/mail-destinations.json";

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Config {
    database_url: String,
    authorization_origin: String,
    workload_identity: String,
    /// Where other applications are called (platform PRD 0100). The SDK reads it. Absent in an installation without that.
    #[serde(default, rename = "services")]
    _services: serde::de::IgnoredAny,
}

pub struct App {
    pub db: PgPool,
    authorization: Client,
    principal: String,
    readiness: Arc<Ed25519KeyPair>,
    access: background::Platform,
    /// The calls between applications. Tests answer them in `routing::platform` themselves.
    #[cfg(not(test))]
    services: fuzzypeanut_sdk::services::Services,
    paused: background::Paused,
    returning: background::Returning,
    pub policy: net::Policy,
    pub sealer: secret::Sealer,
    pub syncing: Arc<turns::Turns>,
    pub wake: tokio::sync::Notify,
    pub sending: send::Limits,
    /// The hosting engine the operator selected (PRD 0093). None is the default: Mail then starts no engine workload and
    /// opens no mail listener, and `hosting`, the only code that asks an engine, refuses everything. No route calls it.
    pub engine: Option<Arc<dyn engine::Engine>>,
}

#[derive(Deserialize)]
pub struct Claims { pub sub: Uuid, pub organization_id: String }

/// What a delegation says about itself. Nothing in it counts until Authorization has verified this same proof.
pub fn claimed(token: &str) -> Result<Claims, Fault> {
    let claims = token.split('.').nth(1).ok_or(UNAUTHORIZED)?;
    let bytes = URL_SAFE_NO_PAD.decode(claims).map_err(|_| UNAUTHORIZED)?;
    // No member has the nil ID: it stands for nobody, as the owner of an organization's mailbox.
    serde_json::from_slice(&bytes).ok().filter(|claims: &Claims| !claims.sub.is_nil()).ok_or(UNAUTHORIZED)
}

/// The verified canonical actor of a request.
#[derive(Clone)]
pub struct Actor {
    pub organization: String,
    pub id: Uuid,
    /// Group IDs with grants in this organization that Authorization matched for this request. Never stored.
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct Fault(pub StatusCode, pub &'static str, pub &'static str);
pub const INVALID: Fault = Fault(StatusCode::BAD_REQUEST, "INVALID_REQUEST", "Check the request details.");
pub const UNAUTHORIZED: Fault = Fault(StatusCode::UNAUTHORIZED, "AUTHENTICATION_REQUIRED", "Sign in to use Mail.");
pub const DENIED: Fault = Fault(StatusCode::FORBIDDEN, "ACCESS_DENIED", "Mail access was denied.");
pub const MISSING: Fault = Fault(StatusCode::NOT_FOUND, "NOT_FOUND", "This item could not be found.");
pub const UNAVAILABLE: Fault = Fault(StatusCode::SERVICE_UNAVAILABLE, "MAIL_UNAVAILABLE", "Mail is temporarily unavailable.");
pub const STALE: Fault = Fault(StatusCode::PRECONDITION_FAILED, "STALE_REVISION", "This item changed elsewhere. Reload it before saving.");
pub const REVISION: Fault = Fault(StatusCode::PRECONDITION_REQUIRED, "REVISION_REQUIRED", "The item revision is required.");
pub const CONFLICT: Fault = Fault(StatusCode::CONFLICT, "CONFLICT", "This request conflicts with the current state.");
pub const TOO_LARGE: Fault = Fault(StatusCode::PAYLOAD_TOO_LARGE, "TOO_LARGE", "This is larger than Mail allows.");

impl Fault {
    pub fn server(failure: net::Failure) -> Fault {
        use net::Failure::*;
        match failure {
            Policy => Fault(StatusCode::BAD_REQUEST, "DESTINATION_NOT_APPROVED", "This mail server is not approved by your administrator."),
            Dns => Fault(StatusCode::BAD_GATEWAY, "HOST_NOT_FOUND", "The mail server name could not be found."),
            Connect => Fault(StatusCode::BAD_GATEWAY, "CONNECTION_FAILED", "The mail server could not be reached."),
            Tls => Fault(StatusCode::BAD_GATEWAY, "TLS_FAILED", "A secure connection to the mail server could not be verified."),
            Protocol => Fault(StatusCode::BAD_GATEWAY, "PROTOCOL_ERROR", "The mail server returned an unexpected response."),
            Answer => Fault(StatusCode::BAD_GATEWAY, "ANSWER_TOO_LARGE", "The mail server sent more than Mail accepts."),
            Authentication => Fault(StatusCode::BAD_REQUEST, "AUTHENTICATION_FAILED", "The mail server rejected the user name or password."),
            Timeout => Fault(StatusCode::GATEWAY_TIMEOUT, "SERVER_TIMEOUT", "The mail server did not respond in time."),
            Access => DENIED,
            Unavailable => Fault(StatusCode::BAD_GATEWAY, "SERVER_UNAVAILABLE", "The mail server is not available at the moment."),
            Disabled => Fault(StatusCode::CONFLICT, "ACCOUNT_DISABLED", "This mailbox is disabled."),
        }
    }
}

impl IntoResponse for Fault {
    fn into_response(self) -> Response {
        let mut response = (self.0, Json(json!({"code":self.1,"message":self.2,"requestId":Uuid::new_v4()}))).into_response();
        if self.0 == StatusCode::SERVICE_UNAVAILABLE { response.headers_mut().insert(header::RETRY_AFTER, header::HeaderValue::from_static("2")); }
        response
    }
}
impl From<sqlx::Error> for Fault {
    fn from(_: sqlx::Error) -> Self { UNAVAILABLE }
}

pub type Reply = Result<Response, Fault>;

pub fn ok(value: impl serde::Serialize) -> Reply { Ok(Json(value).into_response()) }

/// The Gateway's route delegation for this request.
pub fn bearer(headers: &HeaderMap) -> Result<&str, Fault> {
    let mut auth = headers.get_all(header::AUTHORIZATION).iter();
    let token = auth.next().and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer ")).filter(|value| value.len() <= 4096)
        .ok_or(UNAUTHORIZED)?;
    if auth.next().is_some() || headers.contains_key(header::COOKIE) { return Err(UNAUTHORIZED) }
    Ok(token)
}

/// The Mail route resource every delegation is checked against.
pub fn route_resource(organization: &str) -> ResourceReference {
    ResourceReference {
        organization_id: organization.to_owned(), owner: PLUGIN.into(), resource_type: "platform.route".into(),
        id: "mailbox".into(), capability_version: "1.0.0".into(),
    }
}

pub async fn actor(app: &Arc<App>, headers: &HeaderMap) -> Result<Actor, Fault> {
    let token = bearer(headers)?;
    let claims = claimed(token)?;
    let resource = route_resource(&claims.organization_id);
    // The Authorization authority validates the signature and exact claims of this same proof.
    match app.authorization.authorization(ACTION, &resource, token).await {
        Ok(true) => {
            let mut who = Actor { organization: claims.organization_id, id: claims.sub, groups: Vec::new() };
            who.groups = groups::current(app, &who, &resource, token).await?;
            // Background work on behalf of this actor relies on recent authorization evidence, renewed once a minute.
            let known: Option<(bool, bool, chrono::DateTime<chrono::Utc>)> = sqlx::query_as("SELECT denied_at IS NOT NULL OR authorized_at <= clock_timestamp() - interval '30 days',
                    authorized_at < clock_timestamp() - interval '1 minute', clock_timestamp() FROM actor_access WHERE organization=$1 AND actor=$2")
                .bind(&who.organization).bind(who.id).fetch_optional(&app.db).await?;
            match known {
                Some((true, _, now)) => background::requested(app, &who.organization, who.id, now).await,
                Some((false, false, _)) => {}
                _ => {
                    sqlx::query("INSERT INTO actor_access (organization,actor,authorized_at) VALUES ($1,$2,clock_timestamp())
                        ON CONFLICT (organization,actor) DO UPDATE SET authorized_at=excluded.authorized_at")
                        .bind(&who.organization).bind(who.id).execute(&app.db).await?;
                }
            }
            Ok(who)
        }
        Ok(false) => {
            // A validly signed proof without permission withdraws background authority immediately.
            sqlx::query("UPDATE actor_access SET denied_at=coalesce(denied_at, clock_timestamp()), checked_at=clock_timestamp() WHERE organization=$1 AND actor=$2")
                .bind(&claims.organization_id).bind(claims.sub).execute(&app.db).await?;
            Err(DENIED)
        }
        Err(fuzzypeanut_sdk::Error::Api { status: 401 | 403, .. }) => Err(DENIED),
        Err(_) => Err(UNAVAILABLE),
    }
}

/// Background work requires authorization evidence and no later denial. The evidence is the last request of the member
/// that the Authorization authority allowed (`actor`). This is the outer limit: `background` also asks the platform before
/// the work and before each of its lasting effects, so work ends within 5 seconds of a withdrawal (PRD 0098). The evidence
/// counts for 30 days, for the account of a hosted mailbox too (PRD 0093 E-16, amended).
pub const BACKGROUND_AUTHORIZED: &str = "EXISTS (SELECT FROM actor_access x WHERE x.organization=account.organization
    AND x.actor=account.actor AND x.denied_at IS NULL AND x.authorized_at > clock_timestamp() - interval '30 days')";

pub async fn audit<'e>(db: impl sqlx::PgExecutor<'e>, who: &Actor, action: &str, target: Option<Uuid>, outcome: &str) -> Result<(), Fault> {
    sqlx::query("INSERT INTO mail_audit (organization,actor,action,target,outcome) VALUES ($1,$2,$3,$4,$5)")
        .bind(&who.organization).bind(who.id).bind(action).bind(target).bind(outcome).execute(db).await?;
    Ok(())
}

pub fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

pub fn if_match(headers: &HeaderMap) -> Result<i64, Fault> {
    single(headers, "if-match").ok_or(REVISION)?.strip_prefix('"').and_then(|v| v.strip_suffix('"'))
        .and_then(|v| v.parse::<i64>().ok()).filter(|v| *v > 0).ok_or(INVALID)
}

pub fn body<T: serde::de::DeserializeOwned>(headers: &HeaderMap, bytes: &[u8]) -> Result<T, Fault> {
    if !single(headers, "content-type").is_some_and(|v| v.split(';').next() == Some("application/json")) { return Err(INVALID) }
    // Every request is an object. Without this a list of the fields' values in their order would be read as one.
    if bytes.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') { return Err(INVALID) }
    if content::values(bytes) > content::VALUES { return Err(INVALID) }
    serde_json::from_slice(bytes).map_err(|_| INVALID)
}

/// Ready while the database answers. Paused background work is reported, but does not make Mail unhealthy.
async fn health(State(app): State<Arc<App>>) -> Result<Json<Value>, Fault> {
    sqlx::query("SELECT id FROM account LIMIT 0").execute(&app.db).await?;
    Ok(Json(json!({"background": background::state(&app).await})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Challenge { challenge: Uuid }

async fn readiness(State(app): State<Arc<App>>, Json(challenge): Json<Challenge>) -> Result<Json<Value>, Fault> {
    let _ = health(State(app.clone())).await?;
    let now = chrono::Utc::now().timestamp();
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","typ":"JWT"}"#);
    let claims = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json!({
        "iss":app.principal,"sub":app.principal,"aud":"fp.identity","iat":now,"nbf":now,
        "exp":now+5,"jti":challenge.challenge,"scope":"identity:workload-readiness"
    })).map_err(|_| UNAVAILABLE)?);
    let message = format!("{header}.{claims}");
    let signature = URL_SAFE_NO_PAD.encode(app.readiness.sign(message.as_bytes()));
    Ok(Json(json!({"proof":format!("{message}.{signature}")})))
}

fn route(path: &str) -> String { format!("{PREFIX}{path}") }

/// Every route of the service. Apart from `main` only tests build it, on a loopback listener of their own.
pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route(&route("/providers"), get(accounts::providers))
        .route(&route("/accounts"), get(accounts::list).post(accounts::create).put(accounts::update).delete(accounts::remove))
        .route(&route("/accounts/test"), post(accounts::test))
        .route(&route("/accounts/hosted"), post(accounts::connect_hosted))
        .route(&route("/accounts/hosted/disable"), post(accounts::disable_hosted))
        .route(&route("/accounts/hosted/restore"), post(accounts::restore_hosted))
        .route(&route("/accounts/hosted/revoke"), post(accounts::revoke_hosted))
        .route(&route("/accounts/sync"), post(accounts::sync_now))
        .route(&route("/accounts/access"), get(accounts::sharing).put(accounts::share).delete(accounts::revoke))
        .route(&route("/accounts/access/recipients"),
            post(accounts::recipient_search).layer(axum::extract::DefaultBodyLimit::max(4096)))
        .route(&route("/accounts/invitations"), post(accounts::invite))
        .route(&route("/accounts/grants"), post(accounts::grant))
        .route(&route("/accounts/join"), post(accounts::join))
        .route(&route("/folders"), get(folders::list).post(folders::create).put(folders::rename).delete(folders::remove))
        .route(&route("/messages"), get(messages::list))
        .route(&route("/message"), get(messages::read))
        .route(&route("/thread"), get(messages::thread))
        .route(&route("/attachment"), get(messages::attachment))
        .route(&route("/remote-image"), post(proxy::image).layer(DefaultBodyLimit::max(4096)))
        .route(&route("/messages/flags"), post(messages::flags))
        .route(&route("/messages/move"), post(messages::move_messages))
        .route(&route("/messages/delete"), post(messages::delete))
        .route(&route("/drafts"), get(drafts::list).post(drafts::create))
        .route(&route("/draft"), get(drafts::read).put(drafts::save).delete(drafts::discard))
        .route(&route("/draft/attachments"), post(drafts::begin_attachment))
        .route(&route("/draft/attachment"), axum::routing::put(drafts::upload_chunk).delete(drafts::remove_attachment)
            .layer(DefaultBodyLimit::max(3 * 1024 * 1024)))
        .route(&route("/rules"), get(rules::read).put(rules::write))
        .route(&route("/preferences"), get(preferences::read).put(preferences::write))
        // Settings v1: the member's own personal level (up to 10,000 entries per list) and own effective settings.
        .route(&route("/settings/personal"), get(settings::personal).put(settings::write_personal)
            .layer(DefaultBodyLimit::max(4 * 1024 * 1024)))
        .route(&route("/settings/effective"), get(settings::effective))
        // The server and organization levels and the diagnosis of a member's settings each need their own platform
        // settings permission, which Authorization checks on every request.
        .route(&route("/settings/server"), get(settings::server).put(settings::write_server)
            .layer(DefaultBodyLimit::max(4 * 1024 * 1024)))
        .route(&route("/settings/organization"), get(settings::organization).put(settings::write_organization)
            .layer(DefaultBodyLimit::max(4 * 1024 * 1024)))
        .route(&route("/settings/diagnosis/{member}"), get(settings::diagnosis))
        // PRD 0067 B-9 and B-10: an administrator's check of a sender for a member, which is the diagnostic test that the
        // blocked senders declare, with the same diagnosis permission; and the member's own view of who looked.
        .route(&route("/settings/diagnosis/{member}/test/{setting}"), post(settings::test).layer(DefaultBodyLimit::max(4096)))
        .route(&route("/settings/viewed"), get(settings::viewed))
        .route(&route("/send"), post(send::send))
        .route(&route("/submissions"), get(send::list))
        .route(&route("/submission/cancel"), post(send::cancel))
        .route(&route("/submission/retry"), post(send::retry))
        .route(&route("/invitation/respond"), post(send::respond_invitation))
        .route(&route("/scheduling/senders"), get(scheduling::senders))
        .route(&route("/scheduling/messages"), post(scheduling::submit))
        .route(&route("/scheduling/message"), get(scheduling::status))
        .route(&route("/scheduling/message/resubmit"), post(scheduling::resubmit))
        .route(&route("/scheduling/replies"), get(scheduling::replies))
        // PRD 0099: mailboxes of the organization and where their new mail goes, each with the permission for routing.
        .route(&route("/routing/mailboxes"), get(routing::mailbox::list).post(routing::mailbox::create).put(routing::mailbox::update).delete(routing::mailbox::remove))
        .route(&route("/routing/providers"), get(routing::mailbox::providers))
        .route(&route("/routing/mailboxes/test"), post(routing::mailbox::test))
        .route(&route("/routing/mailboxes/applications"), axum::routing::put(routing::mailbox::applications))
        .route(&route("/routing/routes"), get(routing::http::routes).post(routing::http::create).put(routing::http::update).delete(routing::http::remove))
        .route(&route("/routing/routes/activate"), post(routing::http::activate))
        .route(&route("/routing/routes/test"), post(routing::http::test))
        .route(&route("/routing/routes/pause"), post(routing::http::pause))
        .route(&route("/routing/routes/resume"), post(routing::http::resume))
        .route(&route("/routing/applications"), get(routing::outbound::applications))
        .route(&route("/routing/applications/discard"), post(routing::outbound::discard))
        .route(&route("/routing/deliveries"), get(routing::http::deliveries))
        .route(&route("/routing/deliveries/repeat"), post(routing::http::repeat))
        .route(&route("/routing/deliveries/reassign"), post(routing::http::reassign))
        .route(&route("/routing/deliveries/discard"), post(routing::http::discard))
        // For applications and no member: the receiver of a delivery reads its parts.
        .route(&route(&format!("{}/deliveries/{{delivery}}/parts/{{part}}", routing::parts::ROUTE)), get(routing::parts::read))
        // Applications send from a mailbox of the organization. The first two are for an administrator's browser.
        .merge(outbound_routes())
        .route("/health", get(health))
        .route("/.well-known/fp/readiness", post(readiness))
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .layer(axum::middleware::from_fn(content::counted))
        .with_state(app)
}

fn outbound_routes() -> Router<Arc<App>> {
    use routing::outbound::{self, ROUTE};
    let route = |path: &str| format!("{PREFIX}{ROUTE}{path}");
    Router::new()
        .route(&route("/destinations"), get(outbound::destinations))
        .route(&route("/destinations/{destination}"), get(outbound::one_destination))
        .route(&route("/destination"), get(outbound::check))
        .route(&route("/attachments/{attachment}"), axum::routing::put(outbound::upload).layer(DefaultBodyLimit::max(2 * 1024 * 1024)))
        .route(&route("/messages"), post(outbound::submit).layer(DefaultBodyLimit::max(4 * 1024 * 1024)))
        .route(&route("/messages/{operation}"), get(outbound::status))
        .route(&route("/messages/{operation}/cancel"), post(outbound::cancel))
        .route(&route("/messages/{operation}/resubmit"), post(outbound::resubmit))
}

#[tokio::main]
async fn main() -> Result<()> {
    rustls::crypto::ring::default_provider().install_default().map_err(|_| anyhow::anyhow!("TLS provider unavailable"))?;
    if std::env::args().nth(1).as_deref() == Some("migrate") {
        let path = std::env::var("FP_DATABASE_URL_FILE")?;
        let options = fs::read_to_string(path)?.trim().parse::<PgConnectOptions>()?.ssl_mode(PgSslMode::VerifyFull);
        let db = PgPoolOptions::new().max_connections(2).connect_with(options).await?;
        sqlx::migrate!().run(&db).await?;
        return Ok(());
    }
    // Fail closed: a selection Mail does not understand stops it before it connects to anything.
    let selected = engine::selected()?;
    let bundle = Path::new(BUNDLE);
    let application: Value = serde_json::from_slice(&fs::read(bundle.join("application.json"))?)?;
    let config = Config::deserialize(&application)?;
    let ca_path = bundle.join("gateway-ca.crt");
    let options = config.database_url.parse::<PgConnectOptions>()?.ssl_mode(PgSslMode::VerifyFull).ssl_root_cert(&ca_path);
    let db = pool::pool(16).connect_with(pool::limited(options)).await?;
    selected.attach(&db);
    // PRD 0093, E-22: after a restore the operator lists what the engine holds back, and releases it. Both commands run
    // beside the service, with its configuration; neither starts a server, renews a lease or changes a revision.
    match std::env::args().nth(1).as_deref() {
        Some(command @ ("engine-restored" | "engine-release")) => {
            let review = std::env::args().nth(2);
            // The release is of a list the operator read, never of whatever is on hold: it needs that list's name.
            if command == "engine-release" && review.is_none() { anyhow::bail!("engine-release needs the \"review\" that engine-restored printed") }
            println!("{}", serde_json::to_string_pretty(&selected.restored(review.as_deref().filter(|_| command == "engine-release")).await?)?);
            return Ok(());
        }
        _ => {}
    }
    selected.keep();
    let engine = selected.engine.clone();
    let authorization = Client::new(&config.authorization_origin, &fs::read(&ca_path)?)
        .map_err(|_| anyhow::anyhow!("invalid Authorization configuration"))?;
    ensure!(config.workload_identity.starts_with("fp.workload."), "invalid workload identity");
    let readiness_key = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&fs::read(bundle.join("readiness.pk8"))?)
        .map_err(|_| anyhow::anyhow!("invalid readiness key"))?;
    // Fail closed: without the approved destinations and sealing key Mail does not start.
    let policy = net::Policy::load(&fs::read(DESTINATIONS).context("approved mail destinations unavailable")?)?;
    let sealer = secret::Sealer::new(&fs::read(CREDENTIAL_KEY).context("mail credential key unavailable")?)?;
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(&ca_path)? { roots.add(cert?)?; }
    let client = WebPkiClientVerifier::builder(Arc::new(roots)).build()?;
    let certs = CertificateDer::pem_file_iter(bundle.join("tls.crt"))?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(bundle.join("tls.key"))?;
    let tls = ServerConfig::builder().with_client_cert_verifier(client).with_single_cert(certs, key)?;
    let readiness_key = Arc::new(readiness_key);
    let access = background::Platform::new(&config.workload_identity, readiness_key.clone());
    #[cfg(not(test))]
    let services = {
        let key = readiness_key.clone();
        fuzzypeanut_sdk::services::Services::from_application(&application, &fs::read(&ca_path)?, move |message| key.sign(message).as_ref().to_vec())
            .map_err(|_| anyhow::anyhow!("invalid configuration for calls between applications"))?
    };
    let app = Arc::new(App {
        #[cfg(not(test))]
        services,
        db, authorization, principal: config.workload_identity, readiness: readiness_key, access, paused: Default::default(), returning: Default::default(), policy, sealer,
        syncing: Default::default(), wake: tokio::sync::Notify::new(), sending: send::Limits::from_env(), engine,
    });
    sync::spawn(app.clone());
    send::spawn(app.clone());
    routing::deliver::spawn(app.clone());
    // PRD 0093: with an engine selected, what Mail committed and the engine was not told, or did not acknowledge,
    // before the last stop is replayed now. Without one this does nothing: no engine is the default.
    // And not once: the recovery runs for as long as the service does. It asks first for every withdrawal of access
    // that the engine has not confirmed, then reconciles, and tries again by itself after a pause that grows to a
    // bound, so an engine that could not be reached at the start is asked again without anybody's request. What is
    // left unsettled, and an engine that refuses a change it had acknowledged, are written where the workers write
    // their failures.
    if app.engine.is_some() { hosting::recover(app.clone()); }
    let router = router(app);
    axum_server::bind_rustls(SocketAddr::from(([0, 0, 0, 0], 8080)), RustlsConfig::from_config(Arc::new(tls)))
        .serve(router.into_make_service()).await?;
    Ok(())
}
