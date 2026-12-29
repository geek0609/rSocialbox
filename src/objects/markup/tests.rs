use super::attributes::is_number;
use super::text::iso_instant;
use super::*;
use crate::objects::{AccentColor, FileReference, MediaInfo, MediaType, PeerAddress, Shareable};
use crate::protocol::constant as limits;
use uuid::Uuid;

const FILE: &str = "01a22772-9276-7ded-9c96-e180d30b1f88";
const RLO: char = '\u{202E}';

fn src() -> String {
    format!("alice@coffee.com/{FILE}")
}

fn image() -> Vec<Shareable> {
    let file = FileReference {
        location: "alice@coffee.com".into(),
        file_uuid: Uuid::parse_str(FILE).unwrap(),
        key: vec![0; 32].into(),
        name: "a.jxl".into(),
        content_type: "image/jxl".into(),
        size: 10,
        chunk_size: 262_144,
        hash: vec![0; 32].into(),
    };
    let media = MediaInfo {
        kind: MediaType::Image,
        width: Some(10),
        height: Some(10),
        duration_ms: None,
        preview: None,
        placeholder: None,
    };
    vec![Shareable::media(file, media)]
}

fn peer(address: &str) -> PeerAddress {
    PeerAddress::parse(address).unwrap()
}

fn bot() -> PeerAddress {
    peer("echobot@coffee.com")
}

/// The shape of a tree: text as it is and elements as `name[children]`.
fn shape(nodes: &[Node]) -> String {
    let mut out = String::new();
    for node in nodes {
        match node {
            Node::Text(text) => out.push_str(text),
            Node::Element(e) => {
                out.push_str(&e.name);
                out.push('[');
                out.push_str(&shape(&e.children));
                out.push(']');
            }
        }
    }
    out
}

fn rich(text: &str) -> String {
    shape(&parse(Some(text), TextFormat::Rich, &image()))
}

fn of(text: &str, format: TextFormat) -> Vec<Node> {
    parse(Some(text), format, &[])
}

fn first(nodes: &[Node]) -> &Element {
    nodes
        .iter()
        .find_map(|n| match n {
            Node::Element(e) => Some(e),
            Node::Text(_) => None,
        })
        .unwrap()
}

fn attrs(element: &Element) -> Vec<(&str, &str)> {
    element
        .attributes
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect()
}

#[test]
fn formats() {
    let table =
        "<table><tr><th colspan=\"2\">A</th></tr>\n<tr><td>1</td><td><b>2</b></td></tr></table>";
    assert_eq!(rich(table), "table[tr[th[A]]tr[td[1]td[b[2]]]]");
    assert_eq!(shape(&of(table, TextFormat::Basic)), "A\n1b[2]");
    assert_eq!(
        shape(&of(
            "<b>bold</b> <i>it</i> <code>x &lt; y</code><br>",
            TextFormat::Basic
        )),
        "b[bold] i[it] code[x < y]br[]"
    );
    assert_eq!(
        rich(
            "<p>One<br/>two</p><ul> <li>a</li> <li><p>b</p></li> </ul><blockquote><pre lang=\"java\">int x;</pre></blockquote><hr>"
        ),
        "p[Onebr[]two]ul[li[a]li[p[b]]]blockquote[pre[int x;]]hr[]"
    );
    assert_eq!(
        of("<script>", TextFormat::None),
        vec![Node::Text("<script>".into())]
    );
    assert_eq!(
        plain_text(Some("a < b & c"), TextFormat::None).as_deref(),
        Some("a < b & c")
    );
    assert!(parse(None, TextFormat::Rich, &[]).is_empty());
    assert!(of("", TextFormat::Rich).is_empty());
}

#[test]
fn dangerous_markup_is_dropped() {
    let rlo = format!("<a href=\"https://a.com/{RLO}gnp\">x</a>");
    for text in [
        "<script>x</script>",
        "<style>x</style>",
        "<iframe>x</iframe>",
        "<svg>x</svg>",
        "<a href=\"javascript:alert(1)\">x</a>",
        "<a href=\"data:text/html,x\">x</a>",
        "<a href=\"https://good.com@evil.com\">x</a>",
        "<a href=\"https://good.com\\@evil.com\">x</a>",
        &rlo,
        "<a href=\" https://a.com\">x</a>",
        "<a>x</a>",
        "<td>x</td>",
        "<form>x</form>",
    ] {
        assert_eq!(rich(text), "x", "{text}");
    }
    for text in [
        "<b onclick=\"x\">x</b>",
        "<b style=\"color:red\">x</b>",
        "<b class=\"x\">x</b>",
        "<b x=y>x</b>",
        "<b\">x</b>",
        "<B>x</B>",
    ] {
        let nodes = of(text, TextFormat::Rich);
        assert_eq!(shape(&nodes), "b[x]", "{text}");
        assert!(first(&nodes).attributes.is_empty(), "{text}");
    }
    let link = of(
        "<a href=\"https://a.com\" onmouseover=\"x\">x</a>",
        TextFormat::Rich,
    );
    assert_eq!(attrs(first(&link)), vec![("href", "https://a.com")]);
    assert_eq!(rich("<img src=\"https://tracker.com/p.png\">"), "");
    assert_eq!(
        rich("<img src=\"alice@coffee.com/01a22772-9276-7ded-9c96-e180d30b1f89\">"),
        ""
    );
    assert_eq!(rich("<img>"), "");
}

#[test]
fn recovery() {
    assert_eq!(rich("<b>x"), "b[x]");
    assert_eq!(rich("x</b>"), "x");
    assert_eq!(rich("<b><i>x</b>y</i>"), "b[i[x]]y");
    assert_eq!(rich("<br></br>"), "br[]");
    assert_eq!(rich("<b/>x"), "b[]x");
    assert_eq!(rich("<!-- x -->y"), "y");
    assert_eq!(rich("<![CDATA[x]]>y"), "y");
    assert_eq!(rich("<?xml?>y"), "y");
    assert_eq!(rich("&nbsp; a & b &"), "&nbsp; a & b &");
    assert_eq!(rich("&#0;&#xD800;&#9999999;"), "\u{FFFD}\u{FFFD}\u{FFFD}");
    assert_eq!(rich("&lt;&apos;&quot;"), "<'\"");
    assert_eq!(rich("\u{0}x"), "x");
    assert_eq!(rich("a < b"), "a < b");
    assert_eq!(rich("a <1"), "a <1");
    // a tag the text ends inside makes the rest literal, its references still decoded
    assert_eq!(rich("a <b x=\"y &amp; z"), "a <b x=\"y & z");
    assert_eq!(rich("x</b"), "x</b");
    assert_eq!(rich("<!-- x"), "<!-- x");
    // elements out of place are dropped and their content stays
    assert_eq!(rich("<ul>text<li>x</li></ul>"), "textul[li[x]]");
    assert_eq!(
        rich("<table><tr>oops<td>x</td></tr></table>"),
        "oopstable[tr[td[x]]]"
    );
    assert_eq!(rich("<p><p>x</p></p>"), "p[x]");
    assert_eq!(rich("<b><p>x</p></b>"), "b[x]");
    assert_eq!(rich("<code><b>x</b></code>"), "code[x]");
    assert_eq!(
        rich("<a href=\"https://a.com\"><a href=\"https://b.com\">x</a>y</a>"),
        "a[x]y"
    );
    // attribute values in single quotes, without quotes or without a value
    let a = of("<a href='https://a.com'>x</a>", TextFormat::Rich);
    assert_eq!(attrs(first(&a)), vec![("href", "https://a.com")]);
    let a = of("<a href=https://a.com>x</a>", TextFormat::Rich);
    assert_eq!(attrs(first(&a)), vec![("href", "https://a.com")]);
    let table = of(
        "<table><tr><td colspan=2 colspan=3 rowspan>x</td></tr></table>",
        TextFormat::Rich,
    );
    let Node::Element(row) = &first(&table).children[0] else {
        panic!()
    };
    let Node::Element(cell) = &row.children[0] else {
        panic!()
    };
    assert_eq!(attrs(cell), vec![("colspan", "2")]);
    assert_eq!(
        rich("<b data-x=\"1\" data-x=\"2\" data-=\"3\">x</b>"),
        "b[x]"
    );
    let b = of(
        "<b data-x=\"1\" data-x=\"2\" data-=\"3\" data-y_z=\"4\">x</b>",
        TextFormat::Rich,
    );
    assert_eq!(attrs(first(&b)), vec![("data-x", "1")]);
    // limits drop what is past them
    let deep = format!(
        "{}x{}",
        "<b>".repeat(MAX_DEPTH + 5),
        "</b>".repeat(MAX_DEPTH + 5)
    );
    assert_eq!(
        rich(&deep),
        format!("{}x{}", "b[".repeat(MAX_DEPTH), "]".repeat(MAX_DEPTH))
    );
    let max = limits::MARKUP_MAX_ELEMENTS;
    assert_eq!(of(&"<br>".repeat(max + 10), TextFormat::Rich).len(), max);
    assert_eq!(
        rich("<p>a<b>b<i>c</p>d</b>&e<ul>f<li>g"),
        "p[ab[bi[c]]]d&eful[li[g]]"
    );
}

#[test]
fn links_and_images() {
    assert_eq!(
        rich(
            "<a href=\"https://example.com/a?b=1&amp;c=2#d\">x</a> <a href=\"john@coffee.com\">John</a> <a href=\"!tech@coffee.com\">t</a>"
        ),
        "a[x] a[John] a[t]"
    );
    let text = format!(
        "<img src=\"{}\" alt=\"A cat\" width=\"10\" height=\"10\" width=\"0\" data-blurhash=\"x\">",
        src()
    );
    let nodes = parse(Some(&text), TextFormat::Rich, &image());
    let s = src();
    assert_eq!(
        attrs(first(&nodes)),
        vec![
            ("src", s.as_str()),
            ("alt", "A cat"),
            ("width", "10"),
            ("height", "10"),
            ("data-blurhash", "x")
        ]
    );
    // an image is a file the content shares as an image, and nothing else
    let img = format!("<img src=\"{}\">", src());
    assert_eq!(shape(&of(&img, TextFormat::Rich)), "");
    assert_eq!(shape(&parse(Some(&img), TextFormat::Basic, &image())), "");
}

#[test]
fn numbers_have_few_digits() {
    let number = |digits: usize, max| is_number(&format!("{:0>digits$}", 7), 1, max);
    assert!(number(10, MAX_ZOOM) && !number(11, MAX_ZOOM));
    assert!(number(18, MAX_TIME) && !number(19, MAX_TIME));
}

#[test]
fn buttons() {
    let keyboard = "<p><button action=\"yes\" color=\"green\"><b>Yes</b></button> <button action=\"no\" color=\"chartreuse\">No</button></p>";
    let nodes = render(Some(keyboard), TextFormat::Rich, &[], Some(&bot()));
    assert_eq!(shape(&nodes), "p[button[b[Yes]] button[No]]");
    let paragraph = first(&nodes);
    let Node::Element(yes) = &paragraph.children[0] else {
        panic!()
    };
    let Node::Element(no) = &paragraph.children[2] else {
        panic!()
    };
    assert_eq!(attrs(yes), vec![("action", "yes"), ("color", "green")]);
    assert_eq!(attrs(no), vec![("action", "no")]);
    // only a bot's buttons are buttons, and an alias never makes one
    let alice = peer("alice@coffee.com");
    assert_eq!(
        shape(&render(Some(keyboard), TextFormat::Rich, &[], Some(&alice))),
        "p[b[Yes] No]"
    );
    assert_eq!(
        shape(&render(Some(keyboard), TextFormat::Rich, &[], None)),
        "p[b[Yes] No]"
    );
    assert_eq!(shape(&of(keyboard, TextFormat::Basic)), "b[Yes] No");
    let grid = "<table><tr><td><button action=\"a\">A</button></td><td><button action=\"b\">B</button></td></tr></table>";
    assert_eq!(
        shape(&render(Some(grid), TextFormat::Rich, &[], Some(&bot()))),
        "table[tr[td[button[A]]td[button[B]]]]"
    );
    // labels hold basic formatting only, and nothing interactive nests
    assert_eq!(
        rich("<button action=\"x\"><a href=\"https://a.com\">l</a></button>"),
        "button[l]"
    );
    assert_eq!(
        rich("<a href=\"https://a.com\"><button action=\"x\">l</button></a>"),
        "a[l]"
    );
    assert_eq!(
        rich("<button action=\"x\"><button action=\"y\">l</button></button>"),
        "button[l]"
    );
    assert_eq!(
        rich(&format!(
            "<button action=\"x\"><b><img src=\"{}\"></b></button>",
            src()
        )),
        "button[b[]]"
    );
    assert_eq!(
        rich("<button action=\"x\"><command>/x</command></button>"),
        "button[/x]"
    );
    assert_eq!(
        rich("<button action=\"x\"><i><s>a</s></i><br><code>b</code></button>"),
        "button[i[s[a]]br[]code[b]]"
    );
    // a button without a valid action is its label
    assert_eq!(rich("<button>Hi</button>"), "Hi");
    assert_eq!(
        rich(&format!(
            "<button action=\"{}\">Hi</button>",
            "a".repeat(MAX_ACTION + 1)
        )),
        "Hi"
    );
    assert_eq!(rich("<button action=\" \">Hi</button>"), "Hi");
    // labels are plain text, never mentions or commands
    assert_eq!(
        plain_text(
            Some("<button action=\"a\">Go</button> now"),
            TextFormat::Rich
        )
        .as_deref(),
        Some("Go now")
    );
    assert!(
        mentions(
            Some("<button action=\"a\">alice@coffee.com</button>"),
            TextFormat::Rich
        )
        .is_empty()
    );
    assert!(
        commands(
            Some("<button action=\"a\">/start</button>"),
            TextFormat::Rich
        )
        .is_empty()
    );
    assert_eq!(
        button("ok", Some(AccentColor::Green), Some("<b>OK</b>")).unwrap(),
        "<button action=\"ok\" color=\"green\"><b>OK</b></button>"
    );
    let escaped = button("a&b", None, Some("x")).unwrap();
    assert_eq!(escaped, "<button action=\"a&amp;b\">x</button>");
    assert_eq!(
        attrs(first(&of(&escaped, TextFormat::Rich))),
        vec![("action", "a&b")]
    );
    assert!(button("", None, Some("x")).is_err());
}

#[test]
fn styles_and_colors() {
    let nodes = of(
        "<table style=\"invisible\" color=\"blue\"><tr color=\"teal\"><td color=\"red\">x</td></tr></table>",
        TextFormat::Rich,
    );
    let table = first(&nodes);
    assert_eq!(
        attrs(table),
        vec![("style", "invisible"), ("color", "blue")]
    );
    let Node::Element(row) = &table.children[0] else {
        panic!()
    };
    assert_eq!(attrs(row), vec![("color", "teal")]);
    let Node::Element(cell) = &row.children[0] else {
        panic!()
    };
    assert_eq!(attrs(cell), vec![("color", "red")]);
    let plain_table = of(
        "<table style=\"fancy\" color=\"chartreuse\"><tr><td>x</td></tr></table>",
        TextFormat::Rich,
    );
    assert!(first(&plain_table).attributes.is_empty());
    let hr = of("<hr style=\"dashed\" color=\"gray\">", TextFormat::Rich);
    assert_eq!(
        attrs(first(&hr)),
        vec![("style", "dashed"), ("color", "gray")]
    );
    let b = of(
        "<button style=\"outline\" action=\"a\">x</button>",
        TextFormat::Rich,
    );
    assert_eq!(
        attrs(first(&b)),
        vec![("style", "outline"), ("action", "a")]
    );
    // links always look like links, and styles belong to the elements that list them
    let a = of(
        "<a href=\"https://a.com\" color=\"red\">x</a>",
        TextFormat::Rich,
    );
    assert_eq!(attrs(first(&a)), vec![("href", "https://a.com")]);
    let b = of("<b style=\"bold\" color=\"rose\">x</b>", TextFormat::Rich);
    assert_eq!(attrs(first(&b)), vec![("color", "rose")]);
    let span = of("<span color=\"green\">x</span>", TextFormat::Basic);
    assert_eq!(attrs(first(&span)), vec![("color", "green")]);
    assert_eq!(rich("<p><span><i>x</i></span></p>"), "p[span[i[x]]]");
}

#[test]
fn time_and_details() {
    let time = of(
        "At <time value=\"0\" style=\"relative\"/>",
        TextFormat::Basic,
    );
    assert_eq!(shape(&time), "At time[]");
    assert_eq!(
        attrs(first(&time)),
        vec![("value", "0"), ("style", "relative")]
    );
    assert_eq!(
        plain_text(Some("At <time value=\"0\">"), TextFormat::Basic).as_deref(),
        Some("At 1970-01-01T00:00:00Z")
    );
    assert_eq!(iso_instant(MAX_TIME), "9999-12-31T23:59:59.999Z");
    assert_eq!(iso_instant(951_782_400_123), "2000-02-29T00:00:00.123Z");
    assert_eq!(rich(&format!("<time value=\"{}\">", MAX_TIME + 1)), "");
    assert_eq!(rich("<time value=\"-1\">"), "");
    assert_eq!(rich("<time>"), "");
    let details = of(
        "<details open><summary>More</summary><p>x</p></details>",
        TextFormat::Rich,
    );
    assert_eq!(shape(&details), "details[summary[More]p[x]]");
    assert_eq!(attrs(first(&details)), vec![("open", "")]);
    assert_eq!(
        plain_text(
            Some("<details open><summary>More</summary><p>x</p></details>"),
            TextFormat::Rich
        )
        .as_deref(),
        Some("More\nx")
    );
    assert_eq!(
        rich("<details> <summary>S</summary>x</details>"),
        "details[ summary[S]x]"
    );
    // a summary comes first in its details, or it is its text
    assert_eq!(
        rich("<details>x<summary>S</summary></details>"),
        "details[xS]"
    );
    assert_eq!(
        rich("<details><summary>A</summary><summary>B</summary></details>"),
        "details[summary[A]B]"
    );
    assert_eq!(rich("<summary>S</summary>"), "S");
    assert_eq!(
        shape(&of(
            "<details><summary>S</summary>x</details>",
            TextFormat::Basic
        )),
        "Sx"
    );
}

#[test]
fn progress() {
    let text = "<p>Done <progress value=\"3\" max=\"10\" color=\"green\" style=\"ring\"/></p>";
    let host = PeerAddress::host("coffee.com").unwrap();
    let nodes = render(Some(text), TextFormat::Rich, &[], Some(&bot()));
    assert_eq!(shape(&nodes), "p[Done progress[]]");
    assert_eq!(
        shape(&render(Some(text), TextFormat::Rich, &[], Some(&host))),
        "p[Done progress[]]"
    );
    assert_eq!(
        attrs(first(&first(&nodes).children)),
        vec![
            ("value", "3"),
            ("max", "10"),
            ("color", "green"),
            ("style", "ring")
        ]
    );
    // everyone else's progress bars are their value
    let alice = peer("alice@coffee.com");
    assert_eq!(
        shape(&render(Some(text), TextFormat::Rich, &[], Some(&alice))),
        "p[Done 3/10]"
    );
    assert_eq!(
        plain_text(Some(text), TextFormat::Rich).as_deref(),
        Some("Done 3/10")
    );
    assert_eq!(
        plain_text(Some("<progress value=\"50\">"), TextFormat::Rich).as_deref(),
        Some("50/100")
    );
    assert_eq!(
        rich(&format!("<progress value=\"7\" max=\"{MAX_PROGRESS}\">")),
        "progress[]"
    );
    // a value past the maximum, or none, is no progress bar
    assert_eq!(rich("<progress value=\"150\">"), "");
    assert_eq!(rich("<progress value=\"11\" max=\"10\">"), "");
    assert_eq!(rich("<progress max=\"10\">"), "");
    assert_eq!(shape(&of("<progress value=\"1\">", TextFormat::Basic)), "");
    // hosts' buttons are live like bots'
    let live = render(
        Some("<button action=\"a\">x</button>"),
        TextFormat::Rich,
        &[],
        Some(&host),
    );
    assert_eq!(shape(&live), "button[x]");
}

#[test]
fn location() {
    let pin = of(
        "<location lat=\"51.5007292\" lon=\"-0.1246254\" label=\"Big Ben\" zoom=\"15\" color=\"red\"/>",
        TextFormat::Rich,
    );
    assert_eq!(
        attrs(first(&pin)),
        vec![
            ("lat", "51.5007292"),
            ("lon", "-0.1246254"),
            ("label", "Big Ben"),
            ("zoom", "15"),
            ("color", "red")
        ]
    );
    assert_eq!(
        plain_text(
            Some("Meet at <location lat=\"51.5\" lon=\"-0.12\" label=\"Big Ben\">"),
            TextFormat::Rich
        )
        .as_deref(),
        Some("Meet at Big Ben")
    );
    assert_eq!(
        plain_text(
            Some("<location lat=\"51.5\" lon=\"-0.12\">"),
            TextFormat::Rich
        )
        .as_deref(),
        Some("51.5, -0.12")
    );
    assert_eq!(rich("<location lat=\"-90\" lon=\"180\">"), "location[]");
    let clamped = of(
        &format!("<location lat=\"1\" lon=\"2\" zoom=\"21\" label=\"{RLO}\">"),
        TextFormat::Rich,
    );
    assert_eq!(attrs(first(&clamped)), vec![("lat", "1"), ("lon", "2")]);
    for bad in [
        "lat=\"91\" lon=\"0\"",
        "lat=\"0\" lon=\"-180.0000001\"",
        "lat=\"1.12345678\" lon=\"0\"",
        "lat=\"1e5\" lon=\"0\"",
        "lat=\"0\"",
        "lat=\"+1\" lon=\"0\"",
        "lat=\".5\" lon=\"0\"",
        "lat=\"0\" lon=\"0x10\"",
    ] {
        assert_eq!(rich(&format!("<location {bad}>")), "", "{bad}");
    }
    assert_eq!(
        shape(&of("<location lat=\"1\" lon=\"2\">", TextFormat::Basic)),
        ""
    );
    assert_eq!(
        rich("<button action=\"a\"><span color=\"red\">x</span> <time value=\"0\"/></button>"),
        "button[span[x] time[]]"
    );
}

#[test]
fn plain() {
    let text = format!(
        "<h1>Title</h1><p>One &amp; two</p><ul><li>a</li><li>b</li></ul><img src=\"{}\" alt=\"A cat\">",
        src()
    );
    assert_eq!(
        plain_text(Some(&text), TextFormat::Rich).as_deref(),
        Some("Title\nOne & two\na\nb\nA cat")
    );
    assert_eq!(
        plain_text(Some("<b>broken"), TextFormat::Rich).as_deref(),
        Some("broken")
    );
    assert_eq!(
        plain_text(Some(&escape("x < y \"z\"")), TextFormat::Basic).as_deref(),
        Some("x < y \"z\"")
    );
    assert_eq!(
        plain_text(Some(&escape("<script>&amp;</script>")), TextFormat::Basic).as_deref(),
        Some("<script>&amp;</script>")
    );
}

#[test]
fn finds_mentions() {
    let text = "Hi @alice@coffee.com, <a href=\"bob@teapot.com\">Bob</a>, <code>carol@coffee.com</code>, host@coffee.com, \
                <a href=\"https://x.com\">dave@coffee.com</a> and <b>erin@coffee.com</b>";
    assert_eq!(
        mentions(Some(text), TextFormat::Rich),
        vec![
            peer("alice@coffee.com"),
            peer("bob@teapot.com"),
            peer("erin@coffee.com")
        ]
    );
    assert_eq!(
        mentions(Some("<b>alice@coffee.com"), TextFormat::Rich),
        vec![peer("alice@coffee.com")]
    );
}

#[test]
fn finds_commands() {
    let text = "/start then /help:echobot@coffee.com, <command bot=\"echobot@coffee.com\">/ping</command> but not /usr/bin, a/b, \
                /x:alice@coffee.com or <code>/stop</code>";
    let bot = Some(bot());
    assert_eq!(
        commands(Some(text), TextFormat::Rich),
        vec![
            Command {
                name: "start".into(),
                bot: None
            },
            Command {
                name: "help".into(),
                bot: bot.clone()
            },
            Command {
                name: "ping".into(),
                bot
            },
        ]
    );
    assert_eq!(rich("<command>hello</command>"), "hello");
    assert_eq!(
        rich("<command bot=\"alice@coffee.com\">/x</command>"),
        "command[/x]"
    );
    assert_eq!(
        rich("<command bot=\"echobot@coffee.com\">/x:otherbot@coffee.com</command>"),
        "/x:otherbot@coffee.com"
    );
    assert_eq!(rich("<command><b>/x</b></command>"), "command[/x]");
    assert_eq!(rich("<command/>"), "");
}

#[test]
fn finds_urls() {
    assert!(has_url(Some("see https://x.com"), TextFormat::Rich));
    assert!(has_url(
        Some("<a href=\"https://x.com\">here</a>"),
        TextFormat::Rich
    ));
    assert!(has_url(Some("https&#58;//x.com"), TextFormat::Rich));
    assert!(has_url(Some("ht<x>tp://x.com"), TextFormat::Rich));
    assert!(!has_url(
        Some("<a href=\"alice@coffee.com\">Alice</a>"),
        TextFormat::Rich
    ));
}
