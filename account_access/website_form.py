"""Find a sign-in form by what its fields mean, not by a fixed page address.

The page only says which fields to use. It never decides where a password may
go: website_login checks the page's address and every outgoing request itself.
Fields inside embedded frames are never considered.
"""

from typing import NamedTuple

from playwright.sync_api import Error as PlaywrightError

# Field names and button words are public website vocabulary in English and Hebrew.
FIND = r"""() => {
    const elements = [];
    const walk = root => {
        for (const element of root.querySelectorAll('*')) {
            if (elements.length >= 20000) return;
            elements.push(element);
            if (element.shadowRoot) walk(element.shadowRoot);
        }
    };
    walk(document);
    const shown = element => {
        const box = element.getBoundingClientRect();
        return box.width > 1 && box.height > 1
            && element.checkVisibility({visibilityProperty: true, opacityProperty: false});
    };
    const words = value => (value || '').replace(/\s+/g, ' ').trim().toLowerCase();
    const attribute = (element, name) => words(element.getAttribute(name));
    const labels = element => words([...(element.labels || [])].map(label => label.innerText).join(' '));
    const hints = element => words([element.name, element.id, element.placeholder,
        element.getAttribute('aria-label'), labels(element)].join(' '));
    const fills = element => attribute(element, 'autocomplete').split(' ');
    const inputs = elements.filter(element => element.tagName === 'INPUT' && !element.disabled && shown(element)).slice(0, 150);
    const order = new Map(elements.map((element, index) => [element, index]));

    const newPassword = element => fills(element).includes('new-password')
        || /new.?pass|confirm|repeat|re-?enter|create a? ?pass/.test(hints(element));
    const secrets = inputs.filter(element => element.type === 'password');
    const text = inputs.filter(element => ['text', 'email', 'tel', 'number', ''].includes(element.type));

    const codeWords = /one.?time|\botp|otp\b|\b2fa\b|\bmfa\b|totp|two.?factor|verification|verify|auth\w*.?code|security.?code|login.?code|pass.?code|\bcode\b|קוד/;
    const otherCodes = /post|zip|promo|coupon|country|area|dial|captcha|gift|invit|discount|referr|voucher|cvv|cvc|card|sort.?code/;
    const single = element => element.maxLength === 1 && ['text', 'tel', 'number', 'password'].includes(element.type);
    const boxes = inputs.filter(single);
    let codes = [];
    if (boxes.length >= 4 && boxes.length <= 8) {
        codes = boxes;
    } else {
        const named = [...text, ...secrets].filter(element => fills(element).includes('one-time-code'));
        codes = named.length ? named : [...text, ...secrets].filter(element => element.type !== 'email'
            && codeWords.test(hints(element)) && !otherCodes.test(hints(element))
            && !fills(element).some(value => ['username', 'email', 'current-password'].includes(value))
            && !(element.type === 'password' && /pass.?word|סיסמ/.test(hints(element))));
    }
    const passwords = secrets.filter(element => !codes.includes(element) && !newPassword(element));
    const created = secrets.filter(newPassword);

    // Reading order places a field before the control that submits it.
    const place = element => order.get(element);
    const identityWords = /user|e-?mail|login|log.?in|identif|account|member|phone|customer|מייל|משתמש|ת\.?ז|זהות/;
    const identity = element => {
        if (codes.includes(element) || element.type === 'number') return 0;
        if (/search|חיפוש|newsletter|subscribe/.test(hints(element)) || attribute(element, 'role') === 'searchbox') return 0;
        if (fills(element).includes('username')) return 4;
        if (fills(element).includes('email') || element.type === 'email') return 3;
        return identityWords.test(hints(element)) ? 2 : 1;
    };
    const area = element => {
        // Prefer the real form. Otherwise use the closest box with a button that could submit it.
        if (element.form) return element.form;
        let node = element.parentElement || element.getRootNode().host;
        while (node && node !== document.body) {
            if (elements.some(item => button(item) && !away.test(caption(item)) && caption(item) && inside(item, node))) return node;
            node = node.parentElement || node.getRootNode().host;
        }
        return document.body;
    };
    const inside = (element, node) => {
        for (let current = element; current; current = current.parentNode || current.host) if (current === node) return true;
        return false;
    };
    const button = element => (element.tagName === 'BUTTON'
        || (element.tagName === 'INPUT' && ['submit', 'image', 'button'].includes(element.type))
        || attribute(element, 'role') === 'button') && shown(element);
    const caption = element => words(element.innerText || element.value || element.getAttribute('aria-label') || element.title);
    const enter = /^(sign|log)[ -]?(in|on)\b|^login\b|כניסה|התחבר/;
    const go = /^(sign|log)[ -]?(in|on)\b|^login\b|^(next|continue|submit|verify|confirm|proceed|enter|go)\b|כניסה|התחבר|המשך|אישור|אימות/;
    const away = /google|apple|facebook|microsoft|github|twitter|linkedin|saml|sso|single sign|passkey|security key|qr|forgot|reset|sign ?up|register|create|join|show|hide|resend|send (a )?new|another|different|other (way|method)|cancel|back|close|help|language|cookie|accept|reject|שכח|הרשמ|ביטול|חזרה|הצג|הסתר|באמצעות|שפה/;
    const submit = field => {
        const root = area(field);
        const options = elements.filter(element => button(element) && inside(element, root) && !away.test(caption(element)));
        const native = element => element.type === 'submit' || element.type === 'image';
        const rank = element => (go.test(caption(element)) ? 4 : 0) + (native(element) ? 2 : 0)
            + (place(element) > place(field) ? 1 : 0);
        options.sort((first, second) => rank(second) - rank(first) || place(first) - place(second));
        return options.length && rank(options[0]) >= 2 ? options[0] : null;
    };
    const page = words(document.body ? document.body.innerText : '').slice(0, 20000);
    const near = field => {
        // Links and buttons offer other methods. They do not describe this one.
        const root = area(field);
        const copy = words((root === document.body ? document.body : root).innerText);
        let value = copy;
        for (const element of elements) {
            if ((element.tagName === 'A' || button(element)) && inside(element, root)) {
                const label = caption(element);
                if (label.length > 2) value = value.split(label).join(' ');
            }
        }
        return value;
    };
    const kinds = value => {
        const found = [];
        if (/authenticat\w+ app|authenticator|authentication app|authy|1password|code generator|totp|אפליקציית.?אימות/.test(value)) found.push('totp');
        if (/text(ed)? (you|message)|text message|\bsms\b|(sent|send).{0,40}(phone|mobile|number)|phone number ending|מסרון|נייד/.test(value)) found.push('sms');
        if (/(sent|send|check|e-?mailed).{0,60}(e-?mail|inbox|@)|e-?mail.{0,40}code|code.{0,40}e-?mail|למייל|דוא.?ל/.test(value)) found.push('email');
        return found;
    };

    const captcha = elements.some(element => shown(element) && (
        (element.tagName === 'IFRAME' && /recaptcha\/(api2|enterprise)\/(anchor|bframe)|hcaptcha\.com|challenges\.cloudflare\.com|arkoselabs|funcaptcha|geetest/.test(element.src)
            && !/size=invisible/.test(element.src))
        || (element.matches('.g-recaptcha, .h-captcha, .cf-turnstile') && element.dataset.size !== 'invisible')));
    const alerts = elements.some(element => shown(element) && (
        (['alert', 'status'].includes(attribute(element, 'role')) || attribute(element, 'aria-invalid') === 'true'
            || /(^|[-_ ])(error|alert|danger|invalid)/.test(attribute(element, 'class')))
        && /incorrect|invalid|wrong|not match|doesn.t match|don.t match|not recogni|failed|try again|locked|too many|expired|שגוי|לא נכונ|נסה שוב/.test(words(element.innerText || ''))));

    const result = {kind: 'none', username: null, password: null, code: [], submit: null, link: null,
                    methods: [], error: alerts, captcha, signature: '', asks: false, member: false, size: page.length};
    // Generated ids can change whenever a page redraws, so they are left out.
    const signature = field => [result.kind, field.type, field.name || attribute(field, 'autocomplete'), ...result.methods].join(':');
    const finish = field => {
        result.submit = submit(field);
        result.signature = signature(field);
        result.asks = result.kind === 'password' || result.kind === 'identity';
        return result;
    };
    // One page can hold a sign-in form next to a sign-up form.
    const alone = passwords.filter(field => secrets.filter(other => area(other) === area(field)).length === 1);
    const explicit = alone.filter(field => submit(field) && enter.test(caption(submit(field))));
    const chosen = alone.length === 1 && passwords.length === 1 ? alone[0] : explicit.length === 1 ? explicit[0] : null;
    if (!chosen && (created.length || passwords.length > 1)) {
        result.kind = created.length && !passwords.length && /sign ?up|create (an |your )?account|register|הרשמ/.test(page) ? 'none' : 'recovery';
        return result;
    }
    if (codes.length && !passwords.length) {
        result.kind = 'code';
        result.code = codes;
        result.methods = kinds(near(codes[0]));
        if (!result.methods.length) result.methods = kinds(page);
        return finish(codes[0]);
    }
    if (chosen) {
        const field = chosen, root = area(field);
        const before = text.filter(element => inside(element, root) && place(element) < place(field) && identity(element));
        before.sort((first, second) => identity(second) - identity(first) || place(second) - place(first));
        // An early password box can be there only for saved logins. The name comes first.
        const later = before.length ? [] : text.filter(element => inside(element, root) && identity(element) >= 3);
        if (later.length === 1) {
            result.kind = 'identity';
            result.username = later[0];
            return finish(later[0]);
        }
        result.kind = 'password';
        result.password = field;
        result.username = before[0] || null;
        return finish(field);
    }
    const named = text.filter(element => identity(element) >= 2).filter(element => {
        const root = area(element), control = submit(element);
        const copy = words(root === document.body ? '' : root.innerText);
        // The standard name for a sign-in field, even when its button appears only after typing.
        if (fills(element).includes('username') && (!control || go.test(caption(control)))) return true;
        const other = /sign ?up|register|join|הרשמ/.test(copy.slice(0, 400)) && !/(sign|log)[ -]?in|כניסה|התחבר/.test(copy.slice(0, 400));
        return control && go.test(caption(control)) && !other && !/newsletter|subscribe|ניוזלטר/.test(copy.slice(0, 400));
    });
    named.sort((first, second) => identity(second) - identity(first) || place(first) - place(second));
    if (named.length) {
        result.kind = 'identity';
        result.username = named[0];
        return finish(named[0]);
    }
    if (/passkey|security key|face id|touch id|fingerprint|מפתח גישה/.test(page) && /verify|use your|insert|confirm|waiting/.test(page)) result.kind = 'passkey';
    else if (/(approve|confirm|tap|open).{0,60}(your phone|another device|on your device|the app|notification)|check your phone|אשר.{0,30}(בנייד|בטלפון)/.test(page)) result.kind = 'device';
    else if (/checking (your|if the site)|verify(ing)? (that )?you are (a )?human|you.?a?re not a (ro)?bot|protected by anubis|unusual traffic|enable javascript and cookies/.test(page)) result.kind = 'captcha';
    else {
        const controls = elements.filter(element => (element.tagName === 'A' || button(element)) && shown(element)).slice(0, 2000);
        const match = pattern => controls.find(element => pattern.test(caption(element))) || null;
        // This page is a sign-in page that first asks how to continue.
        const email = match(/^((sign|log)[ -]?in|login|continue|use) (with |using |your )?(an? )?(e-?mail|password)( address| and password)?$|^(כניסה|התחברות|המשך) (עם|באמצעות) (מייל|אימייל|דוא.?ל|סיסמה)$/);
        result.link = email || match(/^(sign|log)[ -]?in$|^login$|^(sign|log)[ -]?in or (sign|log|create)[a-z -]*$|already have an account|^ל?(כניסה|התחבר(ות)?)( לחשבון| לאתר)?$/);
        result.asks = Boolean(email);
        const leave = /(^|[^a-z])(log|sign)[-_ ]?(out|off)([^a-z]|$)|^(התנתק(ות)?|יציאה)$/;
        result.member = elements.some(element => ['A', 'BUTTON', 'FORM'].includes(element.tagName) && (
            leave.test(attribute(element, 'href').split('?')[0]) || leave.test(attribute(element, 'action').split('?')[0])
            || (element.tagName !== 'FORM' && words(element.textContent).length < 40 && leave.test(words(element.textContent)))));
        // A short page that is still asking for proof, with nothing to fill in yet.
        // Such a page can already offer to sign out, so that does not settle it.
        const factor = /(two|2|multi)[- ]?(factor|step)|אימות דו/.test(page)
            && !(result.member && /(enable|set ?up|turn on|add|manage|protect|הפעל)/.test(page));
        if (!result.link && page.length < 2500 && (factor
            || /verify (it.?s you|that it.?s you|your identity|your account)|verification (code|method)|(choose|select|pick|how).{0,40}(code|verif)|לאמת את/.test(page))) result.kind = 'choice';
    }
    return result;
}"""

SIGN_IN = frozenset({"password", "identity"})


class Form(NamedTuple):
    kind: str
    username: object = None  # Empty when the page shows only a password.
    password: object = None
    code: tuple = ()
    submit: object = None
    link: object = None
    methods: tuple = ()
    error: bool = False
    captcha: bool = False
    signature: str = ""
    asks: bool = False    # A visitor would have to sign in here.
    member: bool = False  # The page offers to sign out.
    size: int = 0         # Characters of visible text.


LOADING = Form("loading")


def find(page):
    """One consistent look at the page. A page that is changing reads as loading."""
    try:
        found = page.evaluate_handle(FIND)
        try:
            facts = found.evaluate("value => ({kind: value.kind, codes: value.code.length, methods: value.methods, "
                                   "error: value.error, captcha: value.captcha, signature: value.signature, "
                                   "asks: value.asks, member: value.member, size: value.size})")

            def element(name):
                return found.get_property(name).as_element()

            codes = found.get_property("code")
            return Form(facts["kind"], element("username"), element("password"),
                        tuple(codes.get_property(str(index)).as_element() for index in range(facts["codes"])),
                        element("submit"), element("link"), tuple(facts["methods"]),
                        facts["error"], facts["captcha"], facts["signature"], facts["asks"], facts["member"], facts["size"])
        finally:
            found.dispose()
    except PlaywrightError:
        if page.is_closed():
            raise
        return LOADING
