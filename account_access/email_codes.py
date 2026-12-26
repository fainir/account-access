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


def _only_code(*parts):
    found = set()
    for part in parts:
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


# The words of ordinary sign-in text messages. Any other word may be another company's name, so it supplies nothing.
_ORDINARY = frozenset("""
    a about access account accounts action active again alert all allow also always am an and answer any anybody anyone app
    application apps are arent as ask asked asking at attempt attempts auth authenticate authentication authorization
    automatically avoid be because been before below browser but by call called cannot cant case change choose click code codes
    complete computer confirm confirmation contact continue copy correct current customer data date day days delete deleted device
    devices did didnt digit digits disclose do does doesnt done dont either email employee employees end ending enter entered
    entering even ever every expire expired expires expiring factor fast few final finish first follow following for from full get
    give given go good has have havent he hello help here hey hi hour hours how hr hrs i id identity if ignore immediately in
    info information into is isnt it its just keep kindly know last later left let limited link log logged logging login logins
    logon make may me message messages mfa min mins minute minutes mobile more msg must my name need needed never new next no
    nobody none noreply not note notice notification now number of off official on once one only open option or other others our
    ending including otherwise otp our out page passcode password passwords person phone pin please pls press private proceed prompted protect
    provide questions quick rates reason received recent recently registered reply representative representatives request
    requested requesting reset right safe safely safety same screen sec second seconds secret secs secure security see send
    sensitive sent service session share shared shares sharing she should sign signed signin signing signins single site
    sms someone soon staff start step still stop suggest support sure system tap team tell temporary text thank thanks that the
    their them then there these they this those time times to today token too try trying two type under unique unless until up
    urgent us use used user using utc valid validate validation verification verify verifying via visit wait want was wasnt we
    web website welcome well were werent what when where which who whom will wish with within without wont you youll your youre
    yours yourself fa
    קוד הקוד קודך הקודים אימות האימות לאימות הזדהות ההזדהות להזדהות כניסה הכניסה לכניסה התחברות ההתחברות להתחברות להתחבר
    להיכנס חשבון החשבון לחשבון בחשבון חשבונך לחשבונך שלך שלכם שלנו שלי הוא היא זה זו זאת הינו הינה חד פעמי פעמית החד סיסמה
    הסיסמה סיסמא הסיסמא סיסמתך תקף תקפה תוקף בתוקף התוקף יפוג פג למשך עד דקות דקה שעה שעות שניות אין למסור להעביר לשתף לגלות
    אותו אותה אף אחד לאף גורם לאיש מישהו נא אנא יש להזין הזן הזינו הזיני להקליד הקלד הקלידו אתר האתר באתר לאתר אפליקציה
    האפליקציה באפליקציה לאפליקציה שלום היי תודה אם לא ביקשת ביקשתם ביקש את אתה אתם התעלם התעלמו להתעלם הודעה ההודעה מהודעה
    מההודעה נשלח נשלחה לך לכם אליך אליכם לצורך עבור של על עם או כדי ידי מספר בלבד אישי סודי אבטחה האבטחה לאבטחה שימוש השתמש
    השתמשו להשתמש בקוד זמני הזמני לשימוש ברוך ברוכים הבא הבאים מי שמבקש לעולם נבקש ממך מכם אנחנו כל
    apply cancel carrier frequency msgs
""".split()) | {"ל", "ב", "ש"}
# The only words that may stand directly beside a website's name. "Example One" and "Example Mobile" are other companies.
_BESIDE = frozenset("""
    account accounts alert alerts app authentication code codes confirmation id info login message msg noreply notice notification
    official otp passcode password pin security service sign signin sms support team verification verify website
""".split())
_PLACES = frozenset({"il", "uk", "us", "usa", "eu", "ltd", "inc"})
_BEFORE_NAME = frozenset("a an and as at by dear enter for from in is my of on or our the this to use using via welcome with your".split())
_AFTER_NAME = _BESIDE | frozenset("access and automatically did do does dont enter for if is it log never please team to use user was will your".split())
# A website with one of these names is known only by its address or its sender.
_NOUNS = frozenset("""
    bank banking booking business card cards cash coupon credit crypto debit delivery energy flight food game games gas health hotel
    airline clinic dental doctor fashion garage grocery hospital insurance job jobs loan loans market member members money music network news office order orders parcel pay pharmacy post power radio
    school social taxi ticket tickets travel trip tv video wallet water work
""".split())
_ENDINGS = frozenset({"bank", "blog", "fin", "firm", "geek", "ind", "kiwi", "maori", "nom", "school", "shop", "store", "web"})
# Ordinary words that also complete or make up company names, such as Example Mobile, First Example or One.
_COMPANY = r"(?:current|first|mobile|private|(?<!no )one(?![ -]time))\b"
# Words that a bank's code for a card payment at this website would not need.
_SIGN_IN = re.compile(r"\b(?:sign(?:ing|ed)?[- ]?ins?|log(?:ging|ged)?[- ]?(?:in|on)|logins|verif\w+|authenti\w+|accounts?|welcome|"
                      r"2fa|mfa|(?:two|2)[- ](?:step|factor))\b|כניסה|להיכנס|התחבר|הזדהות|אימות|חשבונ?|ברוכ?ים? הבא|ברוך הבא", re.IGNORECASE)
_CODE_TEXT = re.compile(r"\b(?:sign[- ]?in|log[- ]?in|code|passcode|otp|one[- ]time|pin|verif(?:y|ication))\b|קוד|כניסה|חד[- ]פעמי", re.IGNORECASE)
# Any of these means that the message is about something else.
_OTHER_TEXT = re.compile(r"reset|recover|transfer|payment|purchase|receipt|invoice|withdraw|transaction|delete|promo|discount|"
                         r"coupon|gift|sign[- ]?up|registration|\border\s*#|[$€£₪]|\b(?:usd|eur|gbp|ils|nis|amount)\b|"
                         r"תשלום|העברה|איפוס|שחזור|הרשמה|סכום|ש\"ח|עסקה|רכישה|חיוב|אשראי", re.IGNORECASE)
# So does a change to the account, or a password that is not a one-time one.
_CHANGE_TEXT = re.compile(r"\b(?:chang(?:e|es|ed|ing)|updat(?:e|es|ed|ing)|remov(?:e|es|ed|ing|al)|disabl(?:e|es|ed|ing)|deactivat[a-z]*|"
                          r"unlink[a-z]*|allow(?:s|ed|ing)?|turn(?:ed|ing)? o(?:n|ff)|new (?:device|phone|mobile|number|e-?mail|password|computer)|"
                          r"clos(?:e|ing)|eras(?:e|ing)|send(?:ing)?(?! (?:stop|help|this|it)\b)|stop(?! to (?:cancel|end|opt)\b)(?=[ -]))\b|"
                          r"שינוי|לשנות|עדכון|לעדכן|הסר[הת]|להסיר|ביטול|לבטל|מכשיר|החלפ[הת]|להחליף|סגיר[הת]|לסגור|מחיק[הת]|למחוק|"
                          r"העברת|רכישת|לרכוש|עסקת|הרשמת|להירשם", re.IGNORECASE)
# Except in advice such as "If this was not you, reset your password". The condition must deny the request and say nothing
# about its purpose, and a sentence with a number or with what to do with the code is never only advice.
_ADVICE = re.compile(r"(?:^|(?<=[.!?;\n]))[\s(]*(?:if|אם)(?![\w'’])(?=[^,.!?;\n0-9]*(?:\bnot|n['’]?t|לא)(?![\w'’]))"
                     r"(?![^,.!?;\n]*(?:reset|recover|transfer|pay|purchas|delet|chang|updat|remov|disabl|cancel|clos|eras|איפוס|שינוי|לאפס|לשנות|לבטל|לסגור))"
                     r"[^,.!?;\n0-9]*(?:,(?![^.!?;\n]*(?:\b(?:code|enter|use)\b|cancel|clos|eras))[^.!?;\n0-9]*)?(?=[.!?;\n]|$)", re.IGNORECASE)
# The only words of a sign-in text message, apart from warnings. Any other word may be another purpose of the code.
_STATEMENT = frozenset("""
    a access account accounts alert an and app application as asked at attempt auth authenticate authentication automatically below browser
    by code codes complete confirm continue copy digit do does enter expire expired expires expiring fa few for from hello here hey hi
    hour hours hr hrs i id identity immediately in into is it its just later log logged logging login logins logon mfa min mins minute
    minutes my need never not of on once one online only or otp our page passcode pin please pls private proceed received request
    requested screen sec second seconds secret secs secure security service session sign signed signin signing signins single site sms
    soon step team temporary text thank thanks that the then this time times to today two type under until us use used user using valid
    verification verify verifying via want was we web website welcome when will with within you your youre yours yourself apply
""".split()) | {word for word in _ORDINARY if re.match("[א-ת]", word)} - set("""
    למסור להעביר לשתף לגלות ביקשת ביקשתם ביקש התעלם התעלמו להתעלם מישהו גורם לאיש נבקש ממך מכם שמבקש
""".split())
# These are harmless only in exactly this form.
_FORMS = re.compile(r"\b(?:one[- ]?time|temporary|single[- ]use)\s+pass ?words?\b|\bsent\s+to\s+your\s+(?:registered\s+)?(?:phone|mobile)(?:\s+number)?\b|"
                    r"\b(?:for|to)\s+(?:the|your)\s+(?:phone|number|mobile)(?:\s+number)?\s+ending\s+(?:in|with)\b|"
                    r"\b(?:msg|message)s?\s*(?:&|and)\s*data rates may apply\b|\breply (?:stop|help) (?:to (?:cancel|end|opt out)|for help)\b|\bhelp for help\b|"
                    r"\bnew (?:sign|log)[- ]?in\b|\b(?:message|msg) frequency varies\b", re.IGNORECASE)
# A warning tells people what not to do with the code, or what this company never does.
_WARNING = re.compile(r"\s*(?:please\s+)?(?:do not|don['’]?t|never|not|no ?one|nobody|we(?:['’]ll)?(?: will)? (?:never|not)|we won['’]?t|"
                      r"(?:(?:our|the) )?(?:\w+ )?(?:team|staff|employees|representatives?|agents?) (?:will |would )?(?:never|not|won['’]?t)|"
                      r"if|including|even|or|אין|אל|לא|לעולם|אם|נא לא|אנא אל|אף)(?![\w'’])", re.IGNORECASE)
_TEXT_NUMBER = re.compile(r"(?<![\w.,/#$€£₪+@-])(?<!\d:)(?<!\d[ -])"
                          r"(?:\d{3}[ -]\d{3}(?![ -]\d)|\d{4,8})(?![\w@/%$€£₪]|[-.,:]\d)", re.ASCII)
_CODE_PREFIX = re.compile(r"\b([A-Z]{1,3})-(?=[0-9]{4,8}\b)")
_BOUND_CODE = re.compile(r"@([a-z0-9.-]+) #([A-Za-z0-9]+)(\s*[@%]\S*)?", re.IGNORECASE)
_ADDRESS = re.compile(r"(?P<mail>[\w.+-]+@[\w.-]+\w)|(?<![\w@/.-])(?P<scheme>https?://)?(?P<host>(?:[a-z0-9-]+\.)+[a-z]{2,})(?![\w-])"
                      r"(?P<rest>(?::\d+)?/[^\s]*)?", re.IGNORECASE)


def _same_site(host, domain):
    """Whether an address in a message belongs to this website. It must be the same one, or directly above or below it."""
    from .website_network import shared
    host = host.lower().strip(".")
    return host == domain or host.endswith("." + domain) or domain.endswith("." + host) and "." in host and not shared(host)


def _site_label(domain):
    """The part of a website's address that is its own name."""
    from .website_network import SECOND_LEVEL, family
    while (parent := family("https://" + domain)) != domain and parent.split(".")[0] not in _ENDINGS | SECOND_LEVEL:
        domain = parent
    return domain.split(".")[0].replace("-", "")


def _site_name(domain):
    """The name people know this website by, or nothing when an ordinary word could stand for it."""
    from .website_network import SECOND_LEVEL
    plain = _site_label(domain)
    return plain if len(plain) >= 3 and not plain.isdigit() and plain not in _ORDINARY | _NOUNS | _ENDINGS | SECOND_LEVEL else None


def _words(text):
    return [re.sub(r"['’]", "", word).lower() for word in re.findall(r"[^\W\d_]+(?:['’][^\W\d_]+)*", text)]


def _shortened(letters, name):
    """Whether a few letters can be a short form of a name, such as FS or FictStore for fictionalstore."""
    rest = iter(name)
    return bool(name) and letters[:1] == name[0] and all(letter in rest for letter in letters)


def _sent_by(sender, name, domain):
    """Who a message says it comes from: this website, maybe a short form of its name, nobody in particular, or somebody else."""
    if _same_site(sender.strip(), domain):
        return "site"
    joined = "".join(re.findall(r"[^\W_]+", sender)).lower()
    if name:
        pattern = r"(?<![^\W_])" + r"[ .-]?".join(map(re.escape, name)) + r"(?![^\W_])"
        rest = re.sub(pattern, " ", sender, count=1, flags=re.IGNORECASE)
        if rest != sender and not re.search(r"\d", rest) and all(word in _BESIDE | _PLACES for word in _words(rest)):
            return "site"
        if len(joined) >= 5 and joined[:4] == name[:4] and _shortened(joined, name):
            return "similar"  # A sender has at most 11 characters, so a longer name is cut or shortened. That proves little.
    # A site named by a common noun can send under that noun. The message must then have the site's address.
    return "nobody" if joined == _site_label(domain) or all(word in _BESIDE for word in _words(sender)) else "other"


def _reads_as(text, name, domain, origin, prefixed):
    """Whether a text message is about signing in to this website and says nothing that could name another company."""
    text, greeted = re.subn(r"^\s*(?:hi|hello|hey|dear|שלום|היי)\s+[^\W\d_]+\s*(?=[,:!.-])", " ", text, flags=re.IGNORECASE)
    found, tied, foreign = 0, 0, False  # Mentions of the website, those that only say what a code is for, other addresses.

    def mark(match):
        nonlocal found, tied
        found += 1
        before, after = match.string[:match.start()], match.string[match.end():]
        # The website speaks for itself when its name comes first, follows "your", or stands before a word such as code.
        own = (not before.strip(" [(>*\n") or re.search(r"(?<!\w)(?:your|using|the)\s+$", before, re.IGNORECASE)
               or re.match(r"[\])]*\s*(?:" + "|".join(_BESIDE) + r"|here|will)\b", after, re.IGNORECASE))
        tied += bool(not own or re.search(r"\b(?:for|at|with|to|in|on|by|from|of)\s+(?:your\s+|the\s+)?[\"'“(]?$", before, re.IGNORECASE)
                     or re.match(r"[לבמ]-?", match[0]))
        return " | "

    def address(match):
        nonlocal foreign
        if not match["mail"] and _same_site(match["host"], domain):
            return mark(match)
        foreign = True
        return " " if match["mail"] or match["scheme"] or match["rest"] else match[0].replace(".", " ")
    rest = _ADDRESS.sub(address, text)
    if name:
        # In "YOUR WALLET CODE" or "Your Parcel Code Is" a capital letter says nothing about a name.
        spelled = r"[ -]?".join(map(re.escape, name))
        telling = re.search(r"(?<![\w'’])(?:your|is|code|the|for|use|to|in|not|it)(?![\w'’])", re.sub(spelled, " ", rest, flags=re.IGNORECASE)) or re.search(r"[א-ת]", rest)

        def named(match):
            before, after = match.string[:match.start()], match.string[match.end():]
            leads = not before.strip(" [(>*\n")
            first = leads and re.match(r"[\])]?\s*:", after)
            split = " " in match["name"] or "-" in match["name"]
            if not first and (match["name"].islower() and "-" not in match["name"] or not telling and not split and not leads):
                return match[0]
            left, right = re.search(r"([^\W\d_]+)[ -]$", before), re.match(r" ([^\W\d_]+)(?:[ -](?:time|step|factor)\b)?", after, re.IGNORECASE)
            if left and left[1][0].isupper() and left[1].lower() not in _BEFORE_NAME:
                return match[0]  # "Your New Example code" can come from a company called New Example.
            if right and right[1][0].isupper() and right[1].lower() not in _AFTER_NAME and right[0] == " " + right[1]:
                return match[0]
            if re.match(r"\W{0,3}" + _COMPANY, after, re.IGNORECASE):
                return match[0]
            if re.match(r" ?\d{1,3}(?!\d| \d{3}\b|[ -](?:step|digit|factor)\b)", after, re.IGNORECASE):
                return match[0]
            return mark(match)
        rest = re.sub(r"(?<![\w-])(?:[לבמ]-?)?(?P<name>" + spelled + r")(?:['’]s)?(?![\w-])", named, rest, flags=re.IGNORECASE)
    if any(word not in _ORDINARY for word in _words(rest)):
        return False
    if not _only_signs_in(rest):
        return False
    label = re.match(r"([^:|\n]{1,40}):", rest)
    if label and not _CODE_TEXT.search(label[1]) and (re.search(r"\d", label[1]) or any(
            word not in _BESIDE | {"important", "urgent", "in", "to", "do", "not", "never", "share"} for word in _words(label[1]))):
        return False  # "One: 482913 is your code" comes from One.
    if origin == "site" or found and tied < found:
        return True
    # It only says what the code is for, so a bank could have sent it. Then nothing else may look like a name.
    if origin == "similar" or prefixed or re.search(r"\b" + _COMPANY, rest, re.IGNORECASE) or re.match(
            r"\W*\d{1,3}(?!\d|[ -]\d{3}\b|[ -](?:step|digit|factor)\b)", rest, re.IGNORECASE):
        return False
    odd = re.search(r"(?<=[a-z0-9,] )(?!I\b)[A-Z][a-z]+", rest)
    return bool(found and not foreign and not greeted and _SIGN_IN.search(rest) and not (odd and odd[0].lower() not in _BESIDE))


# Even a warning has no reason to say these beside a sign-in code.
_NO_WARNING = frozenset("cancel choose correct end open".split())


def _only_signs_in(text):
    """Whether a message, with the website's own name taken out, says nothing but how to sign in and what never to do."""
    if re.search(r"\b(?:your|the|an|and)\s+application\b", text, re.IGNORECASE):
        return False  # A form that somebody filled in, not an app.
    warned = False
    for part in re.split(r"([.!?;:,\n]|\s[-\u2013\u2014]\s)", _FORMS.sub(" ", _ADVICE.sub(" ", text))):
        words = _words(part)
        if words:
            # Only a warning can go on after a comma, such as "never share it, including with our staff".
            warned = bool(_WARNING.match(part)) and (warned or not re.match(r"\s*(?:if|including|even|or)\b", part, re.IGNORECASE))
            if any(word not in (_ORDINARY - _NO_WARNING if warned else _STATEMENT) for word in words):
                return False
        elif part != ",":
            warned = False
    return True


def _other_purpose(text):
    """Whether a text message is about something else than signing in, apart from advice for somebody who did not ask."""
    text = _ADVICE.sub(" ", text)
    return bool(_OTHER_TEXT.search(text) or _CHANGE_TEXT.search(text))


def website_text_code(sender, body, domain):
    """The single sign-in code in a text message that names one website.

    Called only while that website's sign-in is waiting, for a message that
    arrived after it began. The phone sends every message that looks like a
    code, so one that names no website, or maybe another company, supplies nothing.
    """
    if any(not isinstance(value, str) or not 0 < len(value) <= 2048 for value in (sender, body)):
        return None
    name = _site_name(domain)
    text = re.sub(r"\n\s*(?=\S*[0-9+/])[A-Za-z0-9+/]{11}\s*$", " ", re.sub(r"^\s*<#>", " ", body))
    prefixed = bool(_CODE_PREFIX.search(text))
    text = _CODE_PREFIX.sub(lambda match: "" if _shortened(match[1].lower(), name) else match[0], text)
    bound = _BOUND_CODE.findall(text)
    if bound:
        # A website can end its message with "@address #code" for exactly one address. A second one is a page inside it.
        if len(bound) != 1 or bound[0][2] or not _same_site(bound[0][0], domain):
            return None
        text = _BOUND_CODE.sub(" ", text)
        # The address proves the website, so its name may stand anywhere. Another name may be another purpose.
        own = r"[ -]?".join(map(re.escape, _site_label(domain)))
        if not _only_signs_in(re.sub(r"(?<![\w-])(?:[לבמ]-?)?" + own + r"(?:['’]s)?(?![\w-])", " ", _ADDRESS.sub(
                lambda match: " " if not match["mail"] and _same_site(match["host"], domain) else match[0], text), flags=re.IGNORECASE)):
            return None
    if not _CODE_TEXT.search(text) or _other_purpose(text):
        return None
    if not bound:
        origin = _sent_by(sender, name, domain)
        if origin == "other" or not _reads_as(text, name, domain, origin, prefixed):
            return None
    # The end of a phone number is not a code. Any other second number leaves it open which one is.
    numbers = {re.sub(r"\D", "", match[0]) for match in _TEXT_NUMBER.finditer(re.sub(r"\bending\s+(?:in|with)?\s*[*x•.]*\d+", " ", text))}
    code = next(iter(numbers)) if len(numbers) == 1 else None
    return code if not bound or code == bound[0][1] else None


def leaves_phone(body):
    """The phone app's own rule (SignInMessage.java): whether it would send this message to the Mac at all."""
    return bool(len(body) <= 1000 and _CODE_TEXT.search(body) and not _other_purpose(body)
                and _TEXT_NUMBER.search(_CODE_PREFIX.sub("", body).replace("#", " ")))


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
        return _only_code(subject, text)
    except (ValueError, TypeError, AttributeError, LookupError, RecursionError):
        return None
