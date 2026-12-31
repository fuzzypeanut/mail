//! Bounds for HTML from messages and drafts, and the place where such work is done.
//!
//! The time that parsing needs grows with how deeply elements are nested and with the elements that the parser adds by itself,
//! not only with the length of the text. So the text is first read by the same parser as the cleaning uses, in small steps and
//! without keeping a document, and is given up when it passes a bound. Only what stays within the bounds is cleaned.

use std::{borrow::Cow, cell::{Cell, RefCell}, rc::Rc, time::{Duration, Instant}};
use html5ever::{Attribute, ExpandedName, ParseOpts, QualName, interface::{ElementFlags, NodeOrText, QuirksMode, TreeSink}, local_name, ns,
    tendril::{StrTendril, TendrilSink}};
use tokio::sync::Semaphore;
use uuid::Uuid;
use crate::{Fault, UNAVAILABLE, content::Shares};

const DEPTH: usize = 256;
const ELEMENTS: usize = 50_000;
/// On one element.
const ATTRIBUTES: usize = 256;
/// How often attributes may be added to an element that is there already.
const MERGES: usize = 1000;
/// Children that the parser takes from one element to another.
const MOVED: usize = ELEMENTS / 10;
/// The cleaner keeps a note of each.
const ERRORS: usize = 200_000;
const TIME: Duration = Duration::from_secs(3);
/// Between two looks at the bounds.
const STEP: usize = 1024;

/// Whether the text can be cleaned within the bounds. Without this nothing may be handed to the cleaner.
pub fn bounded(html: &str) -> bool {
    let started = Instant::now();
    let counts = Rc::new(Counts::default());
    // The context in which ammonia parses.
    let mut parser = html5ever::driver::parse_fragment(Sink { counts: counts.clone(), document: node(html_name(), 0) }, ParseOpts::default(),
        QualName::new(None, ns!(html), local_name!("div")), Vec::new(), false);
    let mut rest = html;
    while !rest.is_empty() {
        let (step, after) = rest.split_at(rest.floor_char_boundary(STEP.min(rest.len())));
        parser.process(StrTendril::from(step));
        if counts.exceeded() || started.elapsed() > TIME { return false }
        rest = after;
    }
    parser.finish();
    !counts.exceeded()
}

/// Where the start tag ends with which cleaned HTML begins. A > in an attribute does not end it.
pub fn after_tag(html: &str) -> usize {
    let mut quoted = false;
    for (at, byte) in html.bytes().enumerate() {
        match byte { b'"' => quoted = !quoted, b'>' if !quoted => return at + 1, _ => {} }
    }
    html.len()
}

/// An attribute's value as it stands in a start tag of cleaned HTML.
pub fn attribute<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let (mut rest, value) = (tag, |rest: &'a str| rest.split('"').next());
    while let Some((before, after)) = rest.split_once("=\"") {
        if before.rsplit(' ').next() == Some(name) { return value(after) }
        rest = after.split_once('"')?.1;
    }
    None
}

/// Replace every start tag of this element in cleaned HTML, where < in the text is written as an entity.
pub fn tags(html: &str, element: &str, with: impl Fn(&str) -> String) -> String {
    let mut out = String::with_capacity(html.len());
    let mut rest = html;
    while let Some(start) = rest.find('<') {
        out.push_str(&rest[..start]);
        let (tag, after) = rest[start..].split_at(after_tag(&rest[start..]));
        if tag[1..].strip_prefix(element).is_some_and(|rest| rest.starts_with([' ', '>'])) { out.push_str(&with(tag)) } else { out.push_str(tag) }
        rest = after;
    }
    out.push_str(rest);
    out
}

#[derive(Default)]
struct Counts { depth: Cell<usize>, elements: Cell<usize>, attributes: Cell<usize>, moved: Cell<usize>, merges: Cell<usize>, errors: Cell<usize> }

impl Counts {
    /// An element that is not closed where it was opened makes what is in it deeper by one for each repair.
    fn exceeded(&self) -> bool {
        self.depth.get() > DEPTH || self.elements.get() > ELEMENTS || self.attributes.get() > ATTRIBUTES || self.moved.get() > MOVED
            || self.merges.get() > MERGES || self.errors.get() > ERRORS
    }
}

fn add(count: &Cell<usize>, more: usize) { count.set(count.get() + more) }

struct Node { name: QualName, depth: Cell<usize>, parent: RefCell<Option<Rc<Node>>>, children: Cell<usize>, attributes: Cell<usize>, integration: bool,
    contents: RefCell<Option<Rc<Node>>> }

fn node(name: QualName, depth: usize) -> Rc<Node> { element(name, depth, 0, false) }

fn element(name: QualName, depth: usize, attributes: usize, integration: bool) -> Rc<Node> {
    Rc::new(Node { name, depth: Cell::new(depth), parent: RefCell::new(None), children: Cell::new(0), attributes: Cell::new(attributes), integration,
        contents: RefCell::new(None) })
}

fn html_name() -> QualName { QualName::new(None, ns!(html), local_name!("html")) }

/// Receives the document from the parser and keeps only how deep each open element is and how much is in it.
///
/// **It must answer the parser exactly as the cleaner's own document does** (`RcDom` in ammonia's src/rcdom.rs), or the two
/// read the same text differently and the bounds say nothing about the cleaning. And it must count everything whose work in
/// `RcDom` grows with the text. When ammonia or html5ever changes, compare every function of `TreeSink`, also those that both
/// leave at their default, and then the versions in the test below.
struct Sink { counts: Rc<Counts>, document: Rc<Node> }

impl Sink {
    /// Text counts as a child too: it may be one, or be added to the one before.
    fn place(&self, parent: &Rc<Node>, child: &NodeOrText<Rc<Node>>) {
        add(&parent.children, 1);
        if let NodeOrText::AppendNode(child) = child {
            leave(child);
            let depth = parent.depth.get() + 1;
            child.depth.set(depth);
            *child.parent.borrow_mut() = Some(parent.clone());
            self.counts.depth.set(self.counts.depth.get().max(depth));
        }
    }
    fn create(&self, node: Rc<Node>) -> Rc<Node> {
        add(&self.counts.elements, 1);
        self.counts.attributes.set(self.counts.attributes.get().max(node.attributes.get()));
        node
    }
}

/// The node is in no element any more. It still counts as a child of the one it was in, because after a move that may be
/// another one than is known here.
fn leave(node: &Node) {
    *node.parent.borrow_mut() = None;
}

impl TreeSink for Sink {
    type Handle = Rc<Node>;
    type Output = ();
    type ElemName<'a> = ExpandedName<'a>;
    fn finish(self) {}
    fn parse_error(&self, _: Cow<'static, str>) { add(&self.counts.errors, 1) }
    fn get_document(&self) -> Rc<Node> { self.document.clone() }
    fn elem_name<'a>(&'a self, target: &'a Rc<Node>) -> ExpandedName<'a> { target.name.expanded() }
    fn create_element(&self, name: QualName, attributes: Vec<Attribute>, flags: ElementFlags) -> Rc<Node> {
        self.create(element(name, 0, attributes.len(), flags.mathml_annotation_xml_integration_point))
    }
    fn create_comment(&self, _: StrTendril) -> Rc<Node> { self.create(node(html_name(), 0)) }
    fn create_pi(&self, _: StrTendril, _: StrTendril) -> Rc<Node> { self.create(node(html_name(), 0)) }
    fn append(&self, parent: &Rc<Node>, child: NodeOrText<Rc<Node>>) { self.place(parent, &child) }
    fn append_based_on_parent_node(&self, element: &Rc<Node>, previous: &Rc<Node>, child: NodeOrText<Rc<Node>>) {
        let parent = element.parent.borrow().clone();
        self.place(parent.as_ref().unwrap_or(previous), &child);
    }
    fn append_doctype_to_document(&self, _: StrTendril, _: StrTendril, _: StrTendril) { add(&self.counts.elements, 1) }
    fn get_template_contents(&self, target: &Rc<Node>) -> Rc<Node> {
        target.contents.borrow_mut().get_or_insert_with(|| node(html_name(), target.depth.get() + 1)).clone()
    }
    fn same_node(&self, x: &Rc<Node>, y: &Rc<Node>) -> bool { Rc::ptr_eq(x, y) }
    fn set_quirks_mode(&self, _: QuirksMode) {}
    fn append_before_sibling(&self, sibling: &Rc<Node>, child: NodeOrText<Rc<Node>>) {
        // It always has one: without it the cleaner's document stops the program.
        let parent = sibling.parent.borrow().clone();
        self.place(parent.as_ref().unwrap_or(&self.document), &child);
    }
    fn add_attrs_if_missing(&self, target: &Rc<Node>, attributes: Vec<Attribute>) {
        // Counted as if the element had none of them yet.
        add(&target.attributes, attributes.len());
        self.counts.attributes.set(self.counts.attributes.get().max(target.attributes.get()));
        add(&self.counts.merges, 1);
    }
    fn remove_from_parent(&self, target: &Rc<Node>) { leave(target) }
    fn reparent_children(&self, from: &Rc<Node>, to: &Rc<Node>) {
        // Which nodes these are is not kept, so the depth of what is in them can be too small afterwards. How often this
        // may happen is bounded.
        let children = from.children.replace(0);
        add(&to.children, children);
        add(&self.counts.moved, children.max(1));
    }
    fn is_mathml_annotation_xml_integration_point(&self, target: &Rc<Node>) -> bool { target.integration }
}

/// Reading and cleaning messages takes processor time, so it is done beside the threads that answer requests, at most two at
/// a time.
static PLACES: Semaphore = Semaphore::const_new(2);
/// So one member can't occupy both.
static SHARES: Shares = Shares::new(1);
const WAIT: Duration = Duration::from_secs(20);

pub async fn apart<T: Send + 'static>(member: Uuid, work: impl FnOnce() -> T + Send + 'static) -> Result<T, Fault> {
    let place = tokio::time::timeout(WAIT, async { (SHARES.take(member).await, PLACES.acquire().await) }).await.map_err(|_| UNAVAILABLE)?;
    // The place is given back when the work ends, also when nobody waits for it any more.
    tokio::task::spawn_blocking(move || { let _place = place; work() }).await.map_err(|_| UNAVAILABLE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// Of about this many bytes each, made of markup whose parsing takes much more time than its length suggests.
    fn costly(size: usize) -> Vec<String> {
        let repeated = |text: &str| text.repeat(size / text.len());
        let numbered = |make: &dyn Fn(usize) -> String| { let mut out = String::new(); let mut n = 0; while out.len() < size { out += &make(n); n += 1 } out };
        vec![repeated("<div>"), repeated("<b>"), repeated("<table><td>"), repeated("<b><div></b>"), repeated("<svg><g>"),
            repeated("<div><table></div>"), repeated("<template>"), repeated("<x><div></x>"),
            numbered(&|n| format!("<font size={n}>")), numbered(&|n| format!("<font size={n}><p>a")),
            format!("<p {}>", numbered(&|n| format!("a{n} "))), format!("{}{}", numbered(&|n| format!("<i id={n}>")), repeated("<p>x</p>")),
            numbered(&|n| format!("<html a{n}>")), repeated("<html>"), repeated("<body>")]
    }

    /// The same as HTML inside of foreign markup, where the parser asks the document which rules hold.
    fn costly_inside_foreign_markup(size: usize) -> Vec<String> {
        costly(size).into_iter().map(|html| format!("<math><annotation-xml encoding=\"text/html\">{html}")).collect()
    }

    #[test]
    fn the_versions_are_those_whose_documents_were_compared() {
        // Before changing these, read the comment on `Sink`. `tags` and `attribute` depend on how the serializer writes tags and
        // attributes: name="value", with < > & " in values and < > & in text as entities.
        let locked = |name: &str| include_str!("../Cargo.lock").split("[[package]]").filter(|p| p.contains(&format!("name = \"{name}\"\n")))
            .map(|p| p.split("version = \"").nth(1).unwrap().split('"').next().unwrap().to_owned()).collect::<Vec<_>>();
        assert_eq!((locked("ammonia"), locked("html5ever"), locked("markup5ever")), (vec!["4.2.6".into()], vec!["0.40.1".into()], vec!["0.40.0".into()]));
    }

    #[test]
    fn costly_markup_is_given_up_early_and_shown_as_text() {
        for html in costly(2 * 1024 * 1024).into_iter().filter(|html| !html.starts_with("<body>")) {
            let started = Instant::now();
            assert!(crate::mime::sanitize(&html, &HashMap::new()).is_none(), "{}", &html[..60]);
            assert!(crate::drafts::clean_html(&html).is_none());
            assert!(started.elapsed() < 2 * TIME + Duration::from_secs(2), "{:?} for {}", started.elapsed(), &html[..60]);
        }
        let raw = format!("From: a@one.example\r\nContent-Type: text/html\r\n\r\n<p>Readable</p>{}", "<div>".repeat(2000));
        let (view, urls) = crate::mime::view(raw.as_bytes()).unwrap();
        assert!(view.html.is_none() && view.images.is_empty() && urls.is_empty());
        assert!(view.text.contains("Readable") && !view.text.contains('<'), "{}", &view.text[..view.text.len().min(200)]);
    }

    /// What passes the bounds is cleaned soon, whatever its size: the check has to see everything that costs the cleaner time.
    #[test]
    fn what_passes_the_bounds_is_cleaned_soon() {
        for size in [16 * 1024, 128 * 1024, 512 * 1024, 2 * 1024 * 1024] {
            for html in costly(size).into_iter().chain(costly_inside_foreign_markup(size)) {
                if !bounded(&html) { continue }
                let started = Instant::now();
                crate::mime::sanitize(&html, &HashMap::new());
                let took = started.elapsed();
                println!("cleaned {size} in {took:?}: {}", &html[..60.min(html.len())]);
                assert!(took < TIME + Duration::from_secs(2), "{took:?} for {size} of {}", &html[..60]);
            }
        }
    }

    #[test]
    fn ordinary_mail_stays_within_the_bounds() {
        let quoted = format!("{}Hello{}", "<blockquote><div><p>".repeat(60), "</p></div></blockquote>".repeat(60));
        let table = format!("<table>{}</table>", "<tr><td style=\"color:red\">1</td><td>2</td></tr>".repeat(8000));
        let open = "<p>One<br>two<li>three".repeat(5000);
        let layout = format!("{}x{}", "<table><tr><td>".repeat(20), "</td></tr></table>".repeat(20));
        for html in [quoted, table, open, layout, "a < b".repeat(100_000)] { assert!(bounded(&html), "{}", &html[..40]) }
    }
}
