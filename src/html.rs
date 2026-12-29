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

#[derive(Default)]
struct Counts { depth: Cell<usize>, elements: Cell<usize>, attributes: Cell<usize>, moved: Cell<usize> }

impl Counts {
    /// An element that is not closed where it was opened makes what is in it deeper by one for each repair.
    fn exceeded(&self) -> bool {
        self.depth.get() > DEPTH || self.elements.get() > ELEMENTS || self.attributes.get() > ATTRIBUTES || self.moved.get() > ELEMENTS / 10
    }
}

struct Node { name: QualName, depth: Cell<usize>, attached: Cell<bool>, contents: RefCell<Option<Rc<Node>>> }

fn node(name: QualName, depth: usize) -> Rc<Node> {
    Rc::new(Node { name, depth: Cell::new(depth), attached: Cell::new(false), contents: RefCell::new(None) })
}

fn html_name() -> QualName { QualName::new(None, ns!(html), local_name!("html")) }

/// Receives the document from the parser and keeps only how deep each open element is.
struct Sink { counts: Rc<Counts>, document: Rc<Node> }

impl Sink {
    fn place(&self, child: &NodeOrText<Rc<Node>>, depth: usize) {
        if let NodeOrText::AppendNode(child) = child {
            child.depth.set(depth);
            child.attached.set(true);
            self.counts.depth.set(self.counts.depth.get().max(depth));
        }
    }
    fn create(&self, name: QualName) -> Rc<Node> {
        self.counts.elements.set(self.counts.elements.get() + 1);
        node(name, 0)
    }
}

impl TreeSink for Sink {
    type Handle = Rc<Node>;
    type Output = ();
    type ElemName<'a> = ExpandedName<'a>;
    fn finish(self) {}
    fn parse_error(&self, _: Cow<'static, str>) {}
    fn get_document(&self) -> Rc<Node> { self.document.clone() }
    fn elem_name<'a>(&'a self, target: &'a Rc<Node>) -> ExpandedName<'a> { target.name.expanded() }
    fn create_element(&self, name: QualName, attributes: Vec<Attribute>, _: ElementFlags) -> Rc<Node> {
        self.counts.attributes.set(self.counts.attributes.get().max(attributes.len()));
        self.create(name)
    }
    fn create_comment(&self, _: StrTendril) -> Rc<Node> { self.create(html_name()) }
    fn create_pi(&self, _: StrTendril, _: StrTendril) -> Rc<Node> { self.create(html_name()) }
    fn append(&self, parent: &Rc<Node>, child: NodeOrText<Rc<Node>>) { self.place(&child, parent.depth.get() + 1) }
    fn append_based_on_parent_node(&self, element: &Rc<Node>, previous: &Rc<Node>, child: NodeOrText<Rc<Node>>) {
        self.place(&child, if element.attached.get() { element.depth.get() } else { previous.depth.get() + 1 });
    }
    fn append_doctype_to_document(&self, _: StrTendril, _: StrTendril, _: StrTendril) {}
    fn get_template_contents(&self, target: &Rc<Node>) -> Rc<Node> {
        target.contents.borrow_mut().get_or_insert_with(|| node(html_name(), target.depth.get() + 1)).clone()
    }
    fn same_node(&self, x: &Rc<Node>, y: &Rc<Node>) -> bool { Rc::ptr_eq(x, y) }
    fn set_quirks_mode(&self, _: QuirksMode) {}
    fn append_before_sibling(&self, sibling: &Rc<Node>, child: NodeOrText<Rc<Node>>) { self.place(&child, sibling.depth.get()) }
    fn add_attrs_if_missing(&self, _: &Rc<Node>, _: Vec<Attribute>) {}
    fn remove_from_parent(&self, target: &Rc<Node>) { target.attached.set(false) }
    fn reparent_children(&self, _: &Rc<Node>, _: &Rc<Node>) { self.counts.moved.set(self.counts.moved.get() + 1) }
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
            format!("<p {}>", numbered(&|n| format!("a{n} "))), format!("{}{}", numbered(&|n| format!("<i id={n}>")), repeated("<p>x</p>"))]
    }

    #[test]
    fn costly_markup_is_given_up_early_and_shown_as_text() {
        for html in costly(2 * 1024 * 1024) {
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

    #[test]
    fn ordinary_mail_stays_within_the_bounds() {
        let quoted = format!("{}Hello{}", "<blockquote><div><p>".repeat(60), "</p></div></blockquote>".repeat(60));
        let table = format!("<table>{}</table>", "<tr><td style=\"color:red\">1</td><td>2</td></tr>".repeat(8000));
        let open = "<p>One<br>two<li>three".repeat(5000);
        let layout = format!("{}x{}", "<table><tr><td>".repeat(20), "</td></tr></table>".repeat(20));
        for html in [quoted, table, open, layout, "a < b".repeat(100_000)] { assert!(bounded(&html), "{}", &html[..40]) }
    }
}