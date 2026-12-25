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
    const near = root => {
        // Links and buttons offer other methods. They do not describe this one.
        const found = [], nodes = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
        for (let node = nodes.nextNode(), count = 0; node && count < 20000; node = nodes.nextNode(), count += 1) {
            let parent = node.parentElement;
            if (!node.data.trim() || !parent || parent.closest('button, [role=button], option, script, style, noscript, template')) continue;
            const link = parent.closest('a');
            if (link) {  // "Enter the code from your [authenticator app]" is a sentence. "You can also [use SMS]" is another way.
                const before = words(link.previousSibling && link.previousSibling.nodeType === Node.TEXT_NODE ? link.previousSibling.data : '');
                if (!/\b(from (your|the|an)|(in|open) (your|the))$/.test(before)) continue;
            }
            while (parent.parentElement && getComputedStyle(parent).display === 'contents') parent = parent.parentElement;
            if (parent.checkVisibility({visibilityProperty: true, opacityProperty: false})) found.push(node.data);
        }
        return words(found.join(' ')).slice(0, 20000);
    };
    const kinds = value => {
        const found = [];
        if (/authenticat\w+ app|authenticator|authentication app|authy|1password|code generator|totp|אפליקציית.?אימות/.test(value)) found.push('totp');
        if (/text(ed)? (you|message)|text message|\bsms\b|(sent|send)(?:(?!request|notification|prompt).){0,40}(phone|mobile|number)(?! app\b)|phone number ending|מסרון|נייד/.test(value)) found.push('sms');
        if (/(sent|send|check|e-?mailed).{0,60}(e-?mail|inbox|@)|e-?mail.{0,40}code|code.{0,40}e-?mail|למייל|דוא.?ל/.test(value)) found.push('email');
        return found;
    };
    // Other ways to confirm this sign-in that the page offers. A control counts only when its whole label says so.
    const code = '(?:(?:an? |the |my |your )?(?:one[- ]time |verification |security |login |sign[- ]?in |authentication |access )?(?:pass)?code)';
    const start = '(?:(?:use|try|choose|select|get|enter|receive|send|request|verify|confirm|authenticate)(?: me)? )?(?:' + code
        + ' )?(?:(?:with|using|via|by|through|from|in|on) )?(?:an? |the |my |your )?';
    const phone = '(?:(?: to)?(?: (?:my|your))?(?: (?:phone|mobile|cell)(?: number)?| number)?(?: ending (?:in|with))?[ +()x*•.\\d-]*)';
    const whole = (...parts) => new RegExp('^(?:' + parts.join('|') + ')(?: instead)?[ .…›>→]*$');
    const labelled = {
        totp: whole(start + '(?:google |microsoft |mobile |two-factor |2fa )?(?:authenticator|authentication app|totp)(?: app(?:lication)?)?(?: \\(totp\\))?(?: code)?',
            '(?:שימוש ב|באמצעות |קוד מ)?אפליקציית ?ה?אימות'),
        sms: whole(start + '(?:sms|text message|text)(?: ?/ ?(?:sms|text message|text))?(?: ' + code + '| message)?' + phone,
            '(?:text|sms)(?: me)?(?: ' + code + ')?' + phone, 'send ' + code + ' to (?:my |your )?(?:phone|mobile)(?: number)?',
            '(?:שליחת |שלחו? )?(?:לי )?(?:קוד )?(?:ב|באמצעות )?(?:מסרון|sms|הודעת טקסט|הודעת sms)(?: לנייד)?'),
        email: whole('(?:(?:use|try|choose|select|get|receive|send|request)(?: me)? )?(?:' + code + ' )?(?:(?:with|using|via|by|through|from) )?(?:an? |my |your )?e-?mail(?: me)?(?: '
            + code + ')?(?:(?: to)? \\S+@\\S+)?', 'send ' + code + ' to (?:(?:my |your )?e-?mail(?: address)?|\\S+@\\S+)',
            '(?:שליחת |שלחו? )?(?:לי )?(?:קוד )?(?:ב|ל|באמצעות )?(?:מייל|אימייל|דוא.?ל)')};
    const ask = whole('(?:send|get|request|receive)(?: me)? ' + code, '(?:שליחת|שלחו?|קבלת) (?:לי )?קוד');
    const wider = whole('(?:show |see |view )?(?:more|other)(?: (?:sign[- ]?in|verification|authentication|two-factor))? (?:options|ways|methods)',
        '(?:try|use|choose|select) (?:another|a different)(?: (?:sign[- ]?in|verification|authentication|two-factor))? (?:way|method|option)(?: to (?:sign|log) in)?',
        'אפשרויות נוספות', '(?:ניסיון |לנסות |נסה )?(?:ב)?דרך אחרת');
    // Any of these words anywhere in the control means that it does something else.
    const unsafe = /set ?up|\bget (the|an?|our) (google |microsoft )?auth|\badd\b|enable|disable|turn o|activate|default|prefer|trust|remember|replac|resend|again|new code|another code|install|download|learn|help|lost|can.?t|cannot|don.?t|unable|chang|updat|edit|manage|remov|delet|recover|reset|support|contact|\bcall|approve|notification|push|\blink|sign ?(up|out)|log ?out|newsletter|הוספ|הסר|הגדר|שכח|שינוי|ביטול|איפוס|השבת|שוב|קישור/;
    const leave = /(^|[^a-z])(log|sign)[-_ ]?(out|off)([^a-z]|$)|^(התנתק(ות)?|יציאה)$/;
    const member = items => elements.some(element => (['A', 'BUTTON', 'FORM'].includes(element.tagName) || items && attribute(element, 'role') === 'menuitem') && (
        leave.test(attribute(element, 'href').split('?')[0]) || leave.test(attribute(element, 'action').split('?')[0])
        || (element.tagName !== 'FORM' && words(element.textContent).length < 40 && leave.test(words(element.textContent)))));
    const offered = () => {
        const signed = member(false);
        if (signed && /settings|preferences|manage|enabled|disable|turn off|הגדרות/.test(page)) return;  // Account settings, not a sign-in.
        if (elements.some(element => element.tagName === 'TEXTAREA' && shown(element))) return;  // A message to someone, not a sign-in.
        const says = near(document.body);
        const already = /\b(code|text|sms|message|e-?mail) (that )?(was |has been |just |we (just )?)?sent\b|\b(sent|texted|e-?mailed) (you|your|an?|the|to|it)\b(?!.{0,20}(request|notification|prompt))|on (its|the) way|שלחנו|נשלח/.test(says);
        result.promises = /(will|.ll|going to|about to) (now )?(send|text|e-?mail)|to (receive|get) (an?|your|the) .{0,30}(code|text|sms|message)|כדי לקבל|לקבלת|לשלוח/.test(says);
        const listed = {totp: [], sms: [], email: []}, asks = {sms: [], email: []}, any = [], others = [];
        const told = result.methods.length ? result.methods : kinds(says);
        for (const element of elements) {
            const pressed = button(element);
            if (!pressed && (element.tagName !== 'A' || !shown(element) || !element.href || element.origin !== location.origin)) continue;
            if (element.disabled || attribute(element, 'aria-disabled') === 'true') continue;
            // A form with something else to fill in, such as a message to support, is not a choice.
            if (result.kind !== 'code' && element.form && [...element.form.elements].some(item => shown(item)
                && item.tagName === 'INPUT' && text.includes(item))) continue;
            const full = caption(element), label = words((element.innerText || '').trim().split('\n')[0]) || full;
            if (full.length > 160 || unsafe.test(full)) continue;
            const kind = Object.keys(labelled).filter(name => labelled[name].test(label));
            if (kind.length > 1 || signed && /^(text|sms|e-?mail|מייל|אימייל)$/.test(label)) continue;
            // "Text message" can only choose the way. "Text me a code" already sends one.
            const sends = pressed && /^(send|request)\b|^(text|e-?mail) me\b|^(text|e-?mail)\b.*\bcode\b|^(שליח|שלח)/.test(label);
            if (kind.length) (sends && asks[kind[0]] ? asks : listed)[kind[0]].push(element);
            else if (pressed && ask.test(label)) any.push(element);
            else if (wider.test(label)) others.push(element);
        }
        // A label can sit inside its own control. Two different controls are a question for the owner.
        const only = list => list.length && list.every(item => item === list[0] || inside(item, list[0])
            || item.tagName === 'A' && item.href === list[0].href) ? list[0] : null;
        for (const name of Object.keys(labelled)) {
            const send = !asks[name] ? null : asks[name].length ? only(asks[name]) : told.length === 1 && told[0] === name ? only(any) : null;
            const choice = listed[name].length ? only(listed[name]) : send;
            if (choice) result.offers[name] = choice;
            if (send && !already) result.sends[name] = send;
            else if (send && choice === send) delete result.offers[name];
        }
        result.more = only(others);
        result.place = [result.kind, location.pathname, ...Object.keys(result.offers), result.more ? 'more' : ''].join(':');
    };

    const captcha = elements.some(element => shown(element) && (
        (element.tagName === 'IFRAME' && /recaptcha\/(api2|enterprise)\/(anchor|bframe)|hcaptcha\.com|challenges\.cloudflare\.com|arkoselabs|funcaptcha|geetest/.test(element.src)
            && !/size=invisible/.test(element.src))
        || (element.matches('.g-recaptcha, .h-captcha, .cf-turnstile') && element.dataset.size !== 'invisible')));
    const alerts = elements.some(element => shown(element) && (
        (['alert', 'status'].includes(attribute(element, 'role')) || attribute(element, 'aria-invalid') === 'true'
            || /(^|[-_ ])(error|alert|danger|invalid)/.test(attribute(element, 'class')))
        && /incorrect|invalid|wrong|not match|doesn.t match|don.t match|not recogni|failed|try again|locked|too many|expired|שגוי|לא נכונ|נסה שוב/.test(words(element.innerText || ''))));

    // Words that a website uses when it says no or locks a login, and when it waits for its owner. A page that only
    // mentions them reads the same way. Then nothing is tried again without the owner.
    const no = text => /incorrect|invalid|wrong|not match|doesn.t match|don.t match|not recogni|failed|failure|unsuccessful|exceeded|frozen|denied|not allowed|try again|too many|expired|unusual|suspicious|(?<!un)lock(ed|out)|block(ed)?\b|suspend|disabled|deactivated|restricted|not (find|found)|שגוי|לא נכונ|אינ[םוה] נכונ|נכשל|נסה שוב|נסו שוב|נעול|ננעל|חסו[םמ]|נחס[םמ]|הושעה|יותר מדי/.test(text);
    const waits = /attention|(confirm|verify|check) your (e-?mail|inbox|identity|account)|(sent|emailed|texted) (you|an? )|approve|שלחנו|אמת את|אשר את/.test(page);

    const result = {kind: 'none', username: null, password: null, code: [], submit: null, link: null,
                    methods: [], error: alerts, captcha, signature: '', asks: false, member: false, menu: null, size: page.length,
                    offers: {}, sends: {}, more: null, place: '', promises: false, refuses: no(page), waits};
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
        // Ordinary help on such a page: try again, an unusual sign-in, a code that expired.
        result.refuses = no(page.replace(/try again|unusual|suspicious|expired|נסה שוב|נסו שוב/g, ''));
        result.code = codes;
        result.methods = kinds(near(area(codes[0])));
        if (!result.methods.length) result.methods = kinds(near(document.body));
        if (!result.methods.length) result.methods = kinds(page);  // Only a "Resend SMS" button may say it.
        finish(codes[0]);
        offered();
        return result;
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
        result.member = member(true);
        const signed = member(false);  // A menu that nobody opened is no reason to skip a page that still asks for proof.
        // Some pages add their way out only when the account menu opens. Two such menus are not a clear choice.
        const menus = elements.filter(element => {
            const label = words([element.innerText, element.getAttribute('aria-label'), element.title].join(' '));
            return button(element) && !element.disabled && !element.closest('form') && ['menu', 'true'].includes(attribute(element, 'aria-haspopup'))
                && attribute(element, 'aria-expanded') !== 'true' && label.length < 80 && !unsafe.test(label)
                && /\b(account|profile|user|avatar)\b|חשבון|פרופיל/.test(label);
        });
        result.menu = menus.length === 1 ? menus[0] : null;
        // A short page that is still asking for proof, with nothing to fill in yet.
        // Such a page can already offer to sign out, so that does not settle it.
        const factor = /(two|2|multi)[- ]?(factor|step)|אימות דו/.test(page)
            && !(signed && /(enable|set ?up|turn on|add|manage|protect|הפעל)/.test(page));
        if (!result.link && page.length < 2500 && (factor || !signed && /verify (your|this) device|device verification/.test(page)
            || /verify (it.?s you|that it.?s you|your identity|your account)|verification (code|method)|(choose|select|pick|how).{0,40}(code|verif)|לאמת את/.test(page))) result.kind = 'choice';
    }
    if (['passkey', 'device', 'choice'].includes(result.kind)) offered();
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
    menu: object = None   # The closed account menu, which can hold the way out.
    size: int = 0         # Characters of visible text.
    offers: dict = {}     # Controls for other ways to confirm this sign-in, by kind.
    sends: dict = {}      # Buttons that ask the website to send a code, by kind.
    more: object = None   # The control that shows those other ways.
    place: str = ""       # Tells one page with such controls from the next.
    promises: bool = False  # The page says that it will send a code, not that it did.
    refuses: bool = False   # The page has words that can mean no.
    waits: bool = False     # The page has words that can mean that it waits for its owner.


LOADING = Form("loading")


def find(page):
    """One consistent look at the page. A page that is changing reads as loading."""
    try:
        found = page.evaluate_handle(FIND)
        try:
            facts = found.evaluate("value => ({kind: value.kind, codes: value.code.length, methods: value.methods, "
                                   "error: value.error, captcha: value.captcha, signature: value.signature, "
                                   "asks: value.asks, member: value.member, size: value.size, "
                                   "offers: Object.keys(value.offers), sends: Object.keys(value.sends), place: value.place, promises: value.promises, refuses: value.refuses, waits: value.waits})")

            def element(name):
                return found.get_property(name).as_element()

            def elements(name):
                values = found.get_property(name)
                return {kind: values.get_property(kind).as_element() for kind in facts[name]}

            codes = found.get_property("code")
            return Form(facts["kind"], element("username"), element("password"),
                        tuple(codes.get_property(str(index)).as_element() for index in range(facts["codes"])),
                        element("submit"), element("link"), tuple(facts["methods"]),
                        facts["error"], facts["captcha"], facts["signature"], facts["asks"], facts["member"], element("menu"), facts["size"],
                        elements("offers"), elements("sends"), element("more"), facts["place"], facts["promises"], facts["refuses"], facts["waits"])
        finally:
            found.dispose()
    except PlaywrightError:
        if page.is_closed():
            raise
        return LOADING
