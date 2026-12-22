"""Bounded MIME parsing for an exact, owner-reviewed login-message template.

HTML is parsed as text only. Nothing is rendered, executed or fetched. This is
not an inbox search, a generic six-digit-code extractor or sender authentication.
"""

import email.policy
import re
from email.parser import BytesParser
from html.parser import HTMLParser

MAX_MESSAGE_BYTES = 256_000
MAX_PARTS = 64
MAX_DEPTH = 8


class MessageHTML(HTMLParser):
    blocks = {"br", "p", "div", "li", "tr", "td", "th", "table", "h1", "h2", "h3",
              "h4", "h5", "h6", "blockquote", "section", "article", "hr"}
    unsafe = {"script", "form", "input", "button", "iframe", "object", "embed", "svg",
              "math", "template", "noscript"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text = []
        self.ignored = []
        self.elements = 0

    def handle_starttag(self, tag, attrs):
        self.elements += 1
        if self.elements > 4096 or tag in self.unsafe:
            raise ValueError("unsupported email markup")
        if tag in {"head", "style", "title"}:
            self.ignored.append(tag)
        elif not self.ignored and tag in self.blocks:
            self.text.append(" ")

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)

    def handle_endtag(self, tag):
        if self.ignored:
            if self.ignored[-1] == tag:
                self.ignored.pop()
        elif tag in self.blocks:
            self.text.append(" ")

    def handle_data(self, data):
        if not self.ignored:
            self.text.append(data)


def _validate_tree(part, depth=0, budget=None):
    budget = [0] if budget is None else budget
    budget[0] += 1
    if depth > MAX_DEPTH or budget[0] > MAX_PARTS or part.defects:
        raise ValueError("invalid email structure")
    for name in ["Content-Type", "Content-Transfer-Encoding", "Content-Disposition"]:
        headers = part.get_all(name, [])
        if len(headers) > 1 or any(getattr(header, "defects", ()) for header in headers):
            raise ValueError("ambiguous email part")
    if part.is_multipart():
        for child in part.iter_parts():
            _validate_tree(child, depth + 1, budget)


def _body(part):
    if part.get_content_disposition() == "attachment" or part.get_filename():
        return None
    kind = part.get_content_type()
    if kind in {"text/plain", "text/html"}:
        # Decode strictly: replacing malformed bytes must not create a match.
        raw = part.get_payload(decode=True)
        if not isinstance(raw, bytes) or part.defects:
            raise ValueError("invalid email encoding")
        return kind, raw.decode(part.get_content_charset() or "ascii", errors="strict")
    if part.get_content_maintype() != "multipart":
        return None  # Never look inside forwarded messages or attachments.
    parts = list(part.iter_parts())
    if kind == "multipart/related":
        start = part.get_param("start")
        roots = [child for child in parts if child.get("Content-ID") == start] if start else parts[:1]
        if len(roots) != 1:
            raise ValueError("ambiguous related email")
        return _body(roots[0])
    bodies = [body for child in parts if (body := _body(child)) is not None]
    if kind == "multipart/alternative":
        preferred = "text/plain" if any(body[0] == "text/plain" for body in bodies) else "text/html"
        bodies = [body for body in bodies if body[0] == preferred]
    if len(bodies) > 1:
        raise ValueError("ambiguous email body")
    return bodies[0] if bodies else None


def message_body(raw, source):
    """An internal, bounded body with exact message headers; never an inbox API."""
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_MESSAGE_BYTES:
        return None
    try:
        message = BytesParser(policy=email.policy.default).parsebytes(raw)
        _validate_tree(message)
        for name, expected in [("From", source.sender), ("To", source.recipient),
                               ("Subject", source.subject)]:
            headers = message.get_all(name, [])
            if len(headers) != 1 or getattr(headers[0], "defects", ()):
                return None
            if name == "Subject":
                if str(headers[0]) != expected:
                    return None
            else:
                addresses = headers[0].addresses
                if len(addresses) != 1 or addresses[0].addr_spec.lower() != expected.lower():
                    return None
        body = _body(message)
        if not body:
            return None
        return body
    except (ValueError, TypeError, AttributeError, LookupError, RecursionError):
        return None


def login_code(raw, source):
    body = message_body(raw, source)
    if not body:
        return None
    try:
        kind, text = body
        template = source.template
        if kind == "text/html":
            parser = MessageHTML()
            parser.feed(text)
            parser.close()
            if parser.ignored:
                return None
            # HTML layout and entities can change whitespace, never words,
            # punctuation, the number of codes or the approved message purpose.
            text = " ".join("".join(parser.text).split())
            template = " ".join(template.split())
        pattern = re.escape(template).replace(re.escape("{code}"), r"([0-9]{6})")
        match = re.fullmatch(pattern, text.strip())
        return match[1] if match else None
    except (ValueError, TypeError, AttributeError, LookupError, RecursionError):
        return None


CODE_WORDS = re.compile(r"\b(?:code|passcode|otp|one[- ]time|pin)\b|קוד", re.IGNORECASE)
SIGN_IN_WORDS = re.compile(r"\b(?:sign(?:ing)?[- ]?in|log(?:ging)?[- ]?in|verification|verify|authenticat\w+|security|"
                           r"one[- ]time|access)\b|כניסה|אימות|התחבר", re.IGNORECASE)
OTHER_SUBJECT = re.compile(r"reset|recover|transfer|payment|purchase|order|receipt|invoice|withdraw|transaction|"
                           r"delete|promo|discount|coupon|gift|welcome|activate|confirm your (?:email|account)|"
                           r"sign[- ]?up|regist|תשלום|העברה|איפוס|שחזור|הרשמה|הזמנה", re.IGNORECASE)
OTHER_USE = re.compile(r"transfer|payment|purchase|withdraw|transaction|(?:reset|change)[^.!?]{0,30}password|"
                       r"promo|discount|coupon|gift|delete|תשלום|העברה|איפוס", re.IGNORECASE)
# Not part of a price, date, address or a phone number written in groups.
NUMBER = re.compile(r"(?<![\w.,:/#$€£₪+@-])(?<!\d[ -])(?:\d{3}[ -]\d{3}(?![ -]\d)|\d{4,8})(?![\w@/%$€£₪]|[-.,:]\d)")


def _from_domain(message, domain, recipient):
    for name in ("From", "To"):
        headers = message.get_all(name, [])
        if len(headers) != 1 or getattr(headers[0], "defects", ()) or len(headers[0].addresses) != 1:
            return False
        address = headers[0].addresses[0].addr_spec.lower()
        if name == "To":
            if address != recipient.lower():
                return False
        elif not address.count("@") == 1 or not (
                (sender := address.rpartition("@")[2]) == domain or sender.endswith("." + domain)):
            return False
    return True


def website_login_code(raw, source):
    """The single sign-in code in a message from one website's approved domain.

    Called only while that website's sign-in is waiting, for mail that arrived
    after it began. A message with two possible codes, or about anything else,
    supplies nothing. The sender's name alone is not proof of who sent it; the
    code can be used only on the website the owner linked to this source.
    """
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_MESSAGE_BYTES:
        return None
    try:
        message = BytesParser(policy=email.policy.default).parsebytes(raw)
        _validate_tree(message)
        if not _from_domain(message, source.sender, source.recipient):
            return None
        subjects = message.get_all("Subject", [])
        body = _body(message)
        if len(subjects) != 1 or not body:
            return None
        subject, (kind, text) = " ".join(str(subjects[0]).split()), body
        if kind == "text/html":
            parser = MessageHTML()
            parser.feed(text)
            parser.close()
            if parser.ignored:
                return None
            text = "".join(parser.text)
        text = " ".join(text.split())
        if OTHER_SUBJECT.search(subject) or not SIGN_IN_WORDS.search(subject + " " + text):
            return None
        found = set()
        for part in (subject, text):
            for match in NUMBER.finditer(part):
                before, after = part[max(0, match.start() - 160):match.start()], part[match.end():match.end() + 80]
                nearby = before + " " + after
                digits = re.sub(r"\D", "", match[0])
                if (CODE_WORDS.search(nearby) and not OTHER_USE.search(before[-80:] + " " + after)
                        and not (len(digits) == 4 and digits[:2] in {"19", "20"})):
                    found.add(digits)
        usual = {digits for digits in found if len(digits) == 6}
        choices = usual if len(usual) == 1 else found
        return next(iter(choices)) if len(choices) == 1 else None
    except (ValueError, TypeError, AttributeError, LookupError, RecursionError):
        return None
