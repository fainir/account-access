"""One phone pairing for the text message codes of every added website."""

import hashlib
from pathlib import Path
import ssl
import time

import pytest
from test_phone_recovery import network, owner, send as over_wifi  # noqa: F401 - shared fixture
from test_website_login import owner_check
from test_website_rules import added, exported_accounts, store  # noqa: F401 - shared fixture

from account_access import phone, website
from account_access.account_context import AgentTaskRequest
from account_access.broker import Broker
from account_access.codes import Codes
from account_access.email_codes import leaves_phone, website_text_code
from account_access.errors import AccessError
from account_access.models import CodeSource

SHOP = "fictional-store.com"


@pytest.mark.parametrize("sender,body,code", [
    ("Fictional-Store", "Your verification code is 482913", "482913"),
    ("FictionalStore", "482913 is your one-time code. It expires in 5 minutes.", "482913"),
    ("+1 555 0100", "482913 is your Fictional Store security code. Never share it.", "482913"),
    ("55512", "Fictional Store: Your security code is 482913. Your code expires in 10 minutes.", "482913"),
    ("55512", "[Fictional Store]: 482913 is your verification code", "482913"),
    ("+15550100", "Your FICTIONALSTORE login code: 482 913", "482913"),
    ("55512", "Fictional Store login code:482913", "482913"),
    ("55512", "Use 482913 as your Fictional Store account security code", "482913"),
    ("55512", "Use code 482913 to sign in to Fictional Store.", "482913"),
    ("VERIFY", "482913 is your verification code for Fictional Store", "482913"),
    ("55512", "F-482913 is your Fictional Store verification code.", "482913"),
    ("55512", "Sign-in code for fictional-store.com: 4829", "4829"),
    ("55512", "Your Fictional Store code is 482913. Not you? https://short.example/a1", "482913"),
    ("55512", "Your code is 482913.\n\n@fictional-store.com #482913", "482913"),
    ("55512", "Your code is 482913.\n@login.fictional-store.com #482913", "482913"),
    ("Fictional Store", "\u05e7\u05d5\u05d3 \u05d4\u05db\u05e0\u05d9\u05e1\u05d4 \u05e9\u05dc\u05da \u05d4\u05d5\u05d0 482913", "482913"),
    ("55512", "\u05e7\u05d5\u05d3 \u05d4\u05db\u05e0\u05d9\u05e1\u05d4 \u05e9\u05dc\u05da \u05dc-Fictional Store \u05d4\u05d5\u05d0 482913", "482913"),
])
def test_a_message_that_names_the_waiting_website_supplies_its_code(sender, body, code):
    assert website_text_code(sender, body, SHOP) == code


@pytest.mark.parametrize("sender,body", [
    ("55512", "Your verification code is 482913"),  # It names no website, so it could belong to a bank.
    ("Other Bank", "Your Other Bank code is 482913"),
    ("55512", "Your code for notfictional-store.com is 482913"),
    ("55512", "Your code for fictional-store.com.other-company.com is 482913"),
    ("55512", "Example Bank code is 482913 other-company.com/fictional-store.com"),
    ("55512", "Example Bank: code 482913 for owner@fictional-store.com"),
    ("55512", "Example Bank: 482913 is your code for Fictional Store"),  # A card payment at that shop.
    ("55512", "Example Bank - 482913 is your code for Fictional Store"),
    ("ExampleBank", "482913 is your code for Fictional Store"),
    ("55512", "482913 is your code for Fictional Store"),  # It could confirm a card payment there.
    ("55512", "482913 is your code for Fictional Store, 90.00 EUR"),
    ("55512", "Example Bank: your code is 482913. See fictional-store.com"),
    ("55512", "Your Fictional Store Bank code is 482913"),
    ("55512", "Your code for Fictional Store Bank is 482913"),
    ("55512", "Your New Fictional Store code is 482913"),
    ("ExampleBank", "482913 is your code for fictional-store.com"),
    ("ExampleBank", "Use code 482913 at fictional-store.com. Never share it."),
    ("55512", "Your Example Bank code for Fictional Store is 482913"),
    ("55512", "482913 is your verification code for Fictional Store. Example Bank"),
    ("55512", "Example Bank\n482913 is your verification code for Fictional Store"),
    ("55512", "Bank24: 482913 is your verification code for Fictional Store"),
    ("55512", "Dear Example Bank customer, use 482913 to sign in to Fictional Store"),
    ("55512", "\u05e7\u05d5\u05d3 \u05d4\u05d0\u05d9\u05de\u05d5\u05ea \u05dc\u05e2\u05e1\u05e7\u05d4 \u05d1-Fictional Store \u05d4\u05d5\u05d0 482913"),
    ("ExampleBank", "Your code is 482913.\n@fictional-store.com #482913 @example-bank.com"),
    ("Fictional Store Bank", "Your code is 482913"),
    ("Fictional Store One", "Your code is 482913"), ("First Fictional Store", "Your code is 482913"),
    ("55512", "Your Fictional Store One code is 482913"),
    ("55512", "Your Fictional Store Mobile verification code is 482913"),
    ("55512", "Your Fictional Store 24 code is 482913"),
    ("Fictional Store", "Your Other Bank code is 482913"),
    ("Fictional Store", "Your code for other-company.com is 482913"),
    ("55512", "482913 is your verification code for Fictional Store https://other-bank.com/help"),
    ("55512", "482913 is your verification code for Fictional Store. help@other-bank.com"),
    ("55512", "OBK-482913 is your verification code for Fictional Store"),
    ("55512", "G-482913 is your Fictional Store verification code."),
    ("55512", "<#> 482913 is your verification code for Fictional Store ExampleBank"),
    ("55512", "One: 482913 is your verification code for Fictional Store"),
    ("55512", "365: 482913 is your verification code for Fictional Store"),
    ("55512", "Hello Bank: 482913 is your verification code for Fictional Store"),
    ("55512", "Dear Examplebank! 482913 is your verification code for Fictional Store"),
    ("Final", "482913 is your verification code for Fictional Store"),
    ("FictStore", "482913 is your code for Fictional Store"),
    ("55512", "482913 is your Current verification code for Fictional Store"),
    ("Fictional Store", "Your code is 4829. Reference 771204"),
    ("Fictional Store", "We got a request to reset your password. Your code is 482913"),
    ("Fictional Store", "Your code is 482913.\n@other-company.com #482913"),
    ("Fictional Store", "Your code is 482913.\n@fictional-store.com #111111"),
    ("Fictional Store", "Your code is 482913.\n@fictional-store.com #482913 @other-company.com #482913"),
    ("Fictional Store", "Use code 482913 to approve the payment of 90 USD"),
    ("Fictional Store", "Password reset code: 482913"),
    ("Fictional Store", "Use code 482913 or 771204 to sign in"),
    ("Fictional Store", "Your order 482913 has shipped"),
    ("Fictional Store", "Your code will arrive soon"),
    ("Fictional Store", ""), ("", "Your Fictional Store code is 482913"), (None, "x"), ("x", 7), ("x", "9" * 5000),
])
def test_any_other_message_supplies_nothing(sender, body):
    assert website_text_code(sender, body, SHOP) is None


@pytest.mark.parametrize("domain,body", [
    ("next.com", "Example Bank: 482913 is your security code. Enter it on the next screen."),
    ("next.com", "Your next code is 482913"), ("device.com", "Your device code is 482913"),
    ("call.com", "Your code is 482913. We will never call you for it."),
    ("request.com", "As you request, your code is 482913"), ("express.com", "Your Fictional Express code is 482913"),
    ("fictional-mail.com", "Your code 482913 for owner@fictional-mail.com"),
    ("online.north.fictional-brand.com", "Your North Bank code is 482913"),
    ("online.north.fictional-brand.com", "Your North code is 482913"),
    ("code.com", "Your code code is 482913"), ("verify.com", "Verify: 482913 is your code"), ("x.com", "Your X code is 482913"),
    ("123.com", "Your 123 code is 482913"), ("parcel.com", "Your parcel code is 482913"),
    ("wallet.com", "Your wallet login code is 482913"), ("wallet.com", "YOUR WALLET LOGIN CODE IS 482913"),
    ("parcel.com", "Your Parcel Code Is 482913"), ("card.com", "Card verification code: 482913"),
    ("banking.com", "Banking login code 482913. Never share it."), ("examplebank.bank.in", "Your Bank code is 482913"),
    ("example-shop.web.tr", "Your other-company.web.tr sign-in code is 482913"),
    ("example-shop.web.tr", "Your code is 482913.\n@other-company.web.tr #482913"),
])
def test_ordinary_words_and_other_companies_never_name_the_waiting_website(domain, body):
    assert website_text_code("55512", body, domain) is None
    own = domain if domain.endswith((".tr", ".in")) else ".".join(domain.split(".")[-2:])
    assert website_text_code("55512", f"Your {own} sign-in code is 482913", domain) == "482913"


PURPOSES = [
    "If you asked to reset your password, use your Example code. 482913 is the code.",
    "If you requested a password reset, your Example code is below.\n482913",
    "Never share your Example password reset code!\n482913",
    "If you are trying to delete your account, enter this Example code!\n482913",
    "Your Example code to change your password is 482913",
    "Example: use code 482913 to change the phone number on your account",
    "482913 is your Example code to stop two factor authentication on your account",
    "Your Example code is 482913 to allow a new device to access your account",
    "Your Example code to send 500 from your account is 482913",
    "482913 is your code to change your password\n@example.com #482913",
    "482913 is your Open code to access your Example account",
    "You asked to change your password. 482913 is your Example code",
    "Your password is about to change. Your Example code is 482913",
    "You asked to stop two factor authentication. Your Example code is 482913",
    "Your Example code is 482913. Enter it to change your email.",
    "Your Example code is 482913. It lets a new device sign in.",
    "Your Example code is 482913. Use it to send money.",
    "Your Example code is 482913. Use it to pay.",
    "If you did not ask to change your password, ignore this. Your Example code is 482913",
    "If you did not request a password reset, ignore this. Your Example code is 482913",
    "If this was not you, use the Example code to reset your password. 482913",
    "482913 is your Example password",
    "Your Example code to give a person access to your account is 482913",
    "Your Example code to end your account is 482913",
    "Your Example code to share your account is 482913",
    "Tell our staff your Example code 482913",
    "Your Example support code is 482913",
    "Your Example code to open a new account is 482913",
    "482913 is your Example code. Never share it unless you want to change your email",
    "482913 is your code to remove a device\n@example.com #482913",
    "482913 is your code to turn off two factor\n@example.com #482913",
    "482913 is your code for the new phone number\n@example.com #482913",
    "482913 is your password\n@example.com #482913",
    "482913 is your code to send 500\n@example.com #482913",
    "482913 is your code to add a card\n@example.com #482913",
    "482913 is your code to close your account\n@example.com #482913",
    "Add Card: 482913\n@example.com #482913",
    "ADD A CARD WITH CODE 482913\n@example.com #482913",
    "Close Account: 482913\n@example.com #482913",
    "482913 Approve Login From New Device\n@example.com #482913",
    "Your Example code 482913 lets support into your account\n@example.com #482913",
    "קוד לשינוי הסיסמה שלך ב-Example הוא 482913",
    "482913 הוא הקוד להסרת מכשיר\n@example.com #482913",
    "To close your account enter this code:\n482913\n@example.com #482913",
    "Code to pay John 500:\n482913\n@example.com #482913",
    "Support needs your code to move your money\n482913\n@example.com #482913",
    "קוד להעברת כספים:\n482913\n@example.com #482913",
    "קוד לרכישת כרטיס:\n482913\n@example.com #482913",
    "קוד להסרת מספר הטלפון:\n482913\n@example.com #482913",
    "קוד להחלפת מספר הטלפון:\n482913\n@example.com #482913",
    "Use this code to end your account\n482913\n@example.com #482913",
    "CODE TO MOVE YOUR MONEY -\n482913\n@example.com #482913",
    "Give this code to our staff\n482913\n@example.com #482913",
    "Never mind, give this code to our staff\n482913\n@example.com #482913",
    "Never share it, give it to our support staff\n482913\n@example.com #482913",
    "Do not wait, open a new account with this code\n482913\n@example.com #482913",
    "If you want to end your account, enter this code\n482913\n@example.com #482913",
    "Your Code To Erase Your Account Is 482913\n@example.com #482913",
    "Use this code to cancel your account.\nYour Example code is 482913",
    "CANCEL ACCOUNT. Your Example code is 482913",
    "Your Example code is 482913. Give it to our support staff when they call.",
    "Our representative will call. Tell them this code.\nExample code: 482913",
    "קוד Example להעביר את החשבון שלך הוא 482913",
    "Example: 482913 is your code. Tell it to our representative.",
    "Your Example code is 482913 - tell it to our staff",
    "Your Example code is 482913, share it with our support team",
    "Your Example code is 482913. Reply with this code to open your account.",
    "Your Example code is 482913 (to share your account)",
    "Your Example code is 482913 \"end account\"",
    "Never close your account without this Example code: 482913",
    "Example code 482913: person at the bank wants it",
    "קוד Example הוא 482913. מסור אותו לנציג",
    "Never share this code and use it to cancel your account. Example code: 482913",
    "Do not wait to cancel your account. Your Example code is 482913",
    "Never share this code\u2014use it to cancel your account. Example code: 482913",
    "Never share this code and use it to cancel your account:\n482913\n@example.com #482913",
    "Your Example code is 482913. Don't share it and use it to end your account.",
    "Don't wait to choose your password. Your Example code is 482913",
    "Don't wait to correct your email and phone number. Your Example code is 482913",
    "Your Example code to confirm and complete your application is 482913",
    "Sign the request and application with code 482913\n@example.com #482913",
    "If you do not want your account, cancel it. Your Example code is 482913",
]


@pytest.mark.parametrize("sender", ["55512", "Example"])
@pytest.mark.parametrize("body", PURPOSES)
def test_a_code_for_anything_but_signing_in_supplies_nothing(sender, body):
    assert website_text_code(sender, body, "example.com") is None


@pytest.mark.parametrize("body", [
    "Your code is 482913.\n@example.com #482913",
    "Your Example verification code is 482913. Do not share this code with anyone.",
    "482913 is your Example verification code. Never share it with anyone, including Example employees.",
    "Example: Your security code is 482913. It expires in 10 minutes. Don't share this code with anyone.",
    "482913 is your Example code. We will never call you to ask for it.",
    "Your Example code is 482913. No one from our team will ask for this code.",
    "Use 482913 to verify your identity at Example.",
    "Your Example code is 482913. Msg & data rates may apply. Reply STOP to cancel, HELP for help.",
    "482913 is your Example OTP. Do not share it with anyone. If not you, please contact support.",
    "Your code is 482913.\n\n@example.com #482913",
    "Example code: 482913. Don't share it. Our employees will never ask for the code.\n@example.com #482913",
    "Your Example ID Code is: 482913. Don't share it with anyone.\n@example.com #482913",
    "482913 is your Example login code. Don't reply to this message with your code.",
    "Hi Dana, your Example code is 482913. It is valid for 5 minutes.",
    "You asked to sign in to Example. Your code is 482913.",
    "We received a request to sign in to your Example account. Your code is 482913.",
    "Example: new login attempt. Your code is 482913.",
    "Your Example verification code is 482913. This code will expire in 10 minutes. Please do not reply to this message.",
    "DO NOT share this Example code with anyone. Our staff will NEVER ask for it. Code 482913",
    "Example Security Code: 482913 . Enter this code within 10 minutes. Do not share this code. Employees will never ask for this code.",
    "קוד האימות שלך ל-Example הוא 482913. אין למסור את הקוד לאף אחד.",
    "קוד הכניסה לאתר Example: 482913. הקוד בתוקף למשך 5 דקות. אין להעביר את הקוד לאף גורם.",
    "482913 הוא קוד האימות שלך ב-Example. אם לא ביקשת קוד זה, נא להתעלם מהודעה זו.",
    "שלום, קוד הכניסה שלך לאתר Example הוא 482913. נא לא למסור אותו לאיש.",
    "קוד חד פעמי לכניסה ל-Example: 482913\n@example.com #482913",
    "482913 is your one-time password. If this was not you, change your password.\n@example.com #482913",
    "קוד הכניסה שלך הוא 482913\n@example.com #482913",
    "Security alert: your Example code is 482913", "Your Example code is 482913. If you didn't request this, change your password.",
    "Your Example code is 482913. If this wasn't you, please reset your password.",
    "Use 482913 to log in to your Example account. Valid for 10 minutes. Do not share it with anyone.",
])
def test_advice_beside_a_sign_in_code_does_not_hold_it_back(body):
    assert phone_sends(body) and website_text_code("55512", body, "example.com") == "482913"


def certificate(store, *, lasts=86400):  # noqa: F811
    """What a real start leaves behind: its certificate file, and a record of it."""
    (store.root / "phone").mkdir(mode=0o700, exist_ok=True)
    (store.root / "phone/certificate.pem").write_text(ssl.DER_cert_to_PEM_cert(b"fictional certificate"))
    store.put("phone-listener", {"expires": time.time() + lasts, "fingerprint": hashlib.sha256(b"fictional certificate").hexdigest()})


def pair(store, *, answered=True):  # noqa: F811
    relay = phone.PhoneRelay(store)
    relay.start = lambda **_: None
    relay.ip, relay.fingerprint, relay.server = "192.168.1.9", "a" * 64, type("Server", (), {"server_port": 4443})()
    certificate(store)
    payload = relay.pair(website.PHONE)
    if answered:
        assert send(store, payload["token"], phone.READY, "ready") == {"status": "RECEIVED"}
    return payload


def send(store, token, sender, body, ident="one", at=None):  # noqa: F811
    return phone.deliver(store, website.PHONE, {"id": ident, "sender": sender, "recipient": "paired-android-phone", "body": body,
                                                "received_at": at or time.time()}, pair_token=token)


def begin(store, account, started=None):  # noqa: F811
    codes, started = Codes(store, None), started or time.time() - 1
    codes.begin(account + "-sms", account, started)
    return codes, started


def code(store, codes, account, started):  # noqa: F811
    return codes.resolve(account + "-sms", started, set())


@pytest.fixture
def two(store):  # noqa: F811
    accounts = [added(store, "https://www.fictional-store.com/"), added(store, "https://login.other-example-shop.com/")]
    token = pair(store)["token"]
    assert all(website.connect_method(store, {"account": key, "method": "sms", "consent": True}, choice=website.PHONE)
               for key in accounts)
    return store, token, accounts


def name(store, account):  # noqa: F811
    return store.config().accounts[account].label.split(".")[-2].title()


def test_the_pairing_carries_no_website_and_an_older_phone_app_refuses_it(store):  # noqa: F811
    payload = pair(store, answered=False)
    assert payload["version"] == 2 and payload["source"] == "website-phone" and not {"sender", "template"} & set(payload)
    assert payload["url"].endswith("/v1/login-code/website-phone")


def test_a_code_nobody_scanned_is_not_a_connected_phone(store):  # noqa: F811
    account, = exported_accounts(Broker(store), 1)
    payload = pair(store, answered=False)
    assert not phone.connected(store) and not website.connect_phone(store, account)
    with pytest.raises(AccessError):
        send(store, "x" * 43, phone.READY, "ready")
    assert not phone.connected(store)
    send(store, payload["token"], phone.READY, "ready")
    store.put("website-attempt:" + account, {"started": 1.0, "tries": 1, "repeated": False})
    assert phone.connected(store) and website.connect_phone(store, account)
    assert store.get("website-attempt:" + account)["tries"] == 1  # No step of the owner, so this is no new start.
    pair(store, answered=False)  # A new QR waits for its own phone.
    assert not phone.connected(store)


def test_each_message_reaches_only_the_website_it_names(two):
    store, token, (first, second) = two  # noqa: F811
    codes, started = begin(store, first)
    _, other = begin(store, second)
    assert name(store, first) != name(store, second)
    send(store, token, "55512", f"Your {name(store, first)} code is 482913")
    assert code(store, codes, second, other) is None and code(store, codes, first, started) == "482913"
    assert code(store, codes, second, other) is None
    with pytest.raises(AccessError):  # One code per sign-in.
        send(store, token, "55512", f"Your {name(store, first)} code is 771204", "two")


def test_two_waiting_sign_ins_of_one_company_get_no_guess(store):  # noqa: F811
    accounts = exported_accounts(Broker(store), 2)
    token = pair(store)["token"]
    for account in accounts:
        website.connect_method(store, {"account": account, "method": "sms", "consent": True}, choice=website.PHONE)
        begin(store, account)
    with pytest.raises(AccessError) as refused:
        send(store, token, "55512", f"Your {SHOP} code is 482913")
    assert refused.value.reason == "ambiguous_login_code"


def test_a_message_without_a_waiting_sign_in_is_refused_and_not_kept(two):
    store, token, (first, second) = two  # noqa: F811
    text = f"Your {name(store, first)} code is 482913"
    with pytest.raises(AccessError):
        send(store, token, "55512", text)
    codes, started = begin(store, second)
    for sender, body in (("55512", text), ("My Bank", "Your code is 482913"), ("Mom", "Dinner at 1930?")):
        with pytest.raises(AccessError):
            send(store, token, sender, body)
    with pytest.raises(AccessError):  # A message from before this sign-in began.
        send(store, token, "55512", f"Your {name(store, second)} code is 482913", at=started - 5)
    assert code(store, codes, second, started) is None
    with store.db() as db:
        assert not any("482913" in str(store.unseal(row["id"], row["value"])) for row in db.execute("SELECT id,value FROM records"))


def test_a_typed_code_needs_exactly_one_waiting_sign_in(two):
    store, token, (first, second) = two  # noqa: F811
    codes, started = begin(store, first)
    with pytest.raises(AccessError):
        send(store, token, phone.TYPED, "Your code is 482913")
    _, other = begin(store, second)
    with pytest.raises(AccessError):
        send(store, token, phone.TYPED, "482913")
    codes.finish(second + "-sms", other)
    send(store, token, phone.TYPED, "482913")
    assert code(store, codes, first, started) == "482913"


def test_stopping_the_phone_ends_every_website_at_once(two):
    store, token, accounts = two  # noqa: F811
    codes, started = begin(store, accounts[0])
    assert phone.disconnect(store) == {"status": "DISCONNECTED"}
    with pytest.raises(AccessError):
        send(store, token, "55512", f"Your {name(store, accounts[0])} code is 482913")
    for account in accounts:
        assert "sms" not in website.owner_view(store, account, store.config().accounts[account])["methods"]
        with pytest.raises(AccessError) as stopped:
            begin(store, account)
        assert stopped.value.reason == "phone_not_paired"
    token = pair(store)["token"]  # Connecting a phone again needs no change at any website.
    codes, started = begin(store, accounts[1])
    send(store, token, "55512", f"Your {name(store, accounts[1])} code is 482913")
    assert code(store, codes, accounts[1], started) == "482913"


def test_an_earlier_token_cannot_deliver_after_a_new_pairing(two):
    store, token, (first, _) = two  # noqa: F811
    pair(store)
    begin(store, first)
    with pytest.raises(AccessError):
        send(store, token, "55512", f"Your {name(store, first)} code is 482913")


def test_a_reviewed_exact_message_also_works_through_the_one_pairing(store):  # noqa: F811
    account, = exported_accounts(Broker(store), 1)
    website.connect_method(store, {"account": account, "method": "sms", "consent": True, "sender": "55512",
                                   "template": "Use {code} as your sign-in code"})
    from account_access.factors import enroll
    enroll(store, account + "-sms", {})
    token = pair(store)["token"]
    codes, started = begin(store, account)
    with pytest.raises(AccessError):
        send(store, token, "55513", "Use 482913 as your sign-in code")
    send(store, token, "55512", "Use 482913 as your sign-in code")
    assert code(store, codes, account, started) == "482913"
    assert not website.connect_phone(store, account)  # The owner's own review is never replaced.


def test_a_request_continues_when_the_website_asks_for_a_text_message(store, monkeypatch):  # noqa: F811
    broker = Broker(store)
    waiting, asked = exported_accounts(broker, 2)
    stops = {waiting: iter(["browser_sms_required", None]), asked: iter(["browser_sms_required", None])}

    def read(account, operation, spec, **_):
        if reason := next(stops[account]):
            raise AccessError("NEEDS_USER", reason, "sms")
        return {"authenticated": True}
    monkeypatch.setattr(broker.browser, "read", read)

    def request(account):
        return broker.submit("test", AgentTaskRequest.model_validate({
            "key": account, "session_site": store.config().accounts[account].label,
            "steps": [{"account": account, "operation": "session"}]}))["task_id"]
    early = request(waiting)
    broker.advance(early)
    assert broker.task("test", early)["status"] == "NEEDS_USER" and store.pending(waiting)
    website.connect_waiting(store)
    assert store.pending(waiting)  # No phone is connected yet.
    pair(store)
    website.connect_waiting(store)
    assert not store.pending(waiting)
    late = request(asked)
    broker.advance(late)
    assert broker.task("test", late)["status"] == "RETRYABLE"
    for task in (early, late):
        broker.advance(task)
        assert broker.task("test", task)["status"] == "COMPLETED"


def test_the_owners_check_also_uses_the_connected_phone(store, monkeypatch):  # noqa: F811
    broker = Broker(store)
    account, = exported_accounts(broker, 1)
    stops = iter(["browser_device_required", "browser_sms_required", None])

    def read(*_, **__):
        if reason := next(stops):
            raise AccessError("NEEDS_USER", reason, "sms" if "sms" in reason else "device")
        return {"authenticated": True}
    monkeypatch.setattr(broker.browser, "read", read)
    pair(store)
    first = broker.run("test", account, "session")
    assert first["reason"] == "browser_device_required"
    assert broker.run("test", account, "session")["status"] == "NEEDS_USER"  # Kept until the owner reviews it.
    seen = [first["challenge"]["id"]]
    job, shown = owner_check(broker, account, reviewed=seen)
    assert (job["status"], job["reason"], shown["challenges"]) == ("RETRYABLE", "website_phone_connected", []), job
    job, _ = owner_check(broker, account, reviewed=seen)  # The app repeats the same press after a pause.
    assert job["status"] == "CONNECTED" and not store.pending(account), job


def test_a_phone_source_for_a_shared_address_is_refused():
    for sender in ("github.io", "co.il", "not a domain", "*", ""):
        with pytest.raises(ValueError):
            CodeSource(kind="phone_relay", message_purpose=website.PURPOSE, sender=sender, recipient="paired-android-phone")


def test_removing_a_website_keeps_the_phone_for_the_others(two):
    store, token, (first, second) = two  # noqa: F811
    website.remove(store, {"account": first, "consent": True})
    assert phone.connected(store) and first + "-sms" not in store.config().code_sources
    codes, started = begin(store, second)
    send(store, token, "55512", f"Your {name(store, second)} code is 482913")
    assert code(store, codes, second, started) == "482913"


def exact(store, template="Use {code} as your sign-in code"):  # noqa: F811
    account, = exported_accounts(Broker(store), 1)
    website.connect_method(store, {"account": account, "method": "sms", "consent": True, "sender": "55512", "template": template})
    return account


@pytest.mark.parametrize("phone_first", [True, False])
def test_an_exact_message_needs_no_pairing_of_its_own(store, phone_first):  # noqa: F811
    token = pair(store)["token"] if phone_first else None
    account = exact(store)
    assert phone.paired(store, account + "-sms") is phone_first
    token = token or pair(store)["token"]
    codes, started = begin(store, account)
    send(store, token, "55512", "Use 482913 as your sign-in code")
    assert code(store, codes, account, started) == "482913"


def test_a_method_the_owner_disabled_stays_disabled_when_the_phone_connects(store):  # noqa: F811
    account = exact(store)
    from account_access.factors import revoke
    revoke(store, account + "-sms")
    pair(store)
    with pytest.raises(AccessError) as stopped:
        begin(store, account)
    assert stopped.value.reason == "verification_source_disabled"


def test_pairing_one_exact_message_ends_the_pairing_for_every_website(store):  # noqa: F811
    account = exact(store)
    token = pair(store)["token"]
    relay = phone.PhoneRelay(store)
    relay.start = lambda **_: None
    relay.ip, relay.fingerprint, relay.server = "192.168.1.9", "a" * 64, type("Server", (), {"server_port": 4443})()
    relay.pair(account + "-sms")
    assert not phone.connected(store)  # The phone keeps one pairing, so the app must not say that this one still works.
    with pytest.raises(AccessError):
        send(store, token, phone.READY, "ready")


@pytest.mark.parametrize("again", [False, True])
def test_stopping_the_phone_also_ends_a_sign_in_that_already_has_its_code(two, again):
    store, token, (first, _) = two  # noqa: F811
    codes, started = begin(store, first)
    send(store, token, "Fictional-Store", "Your code is 482913")
    phone.disconnect(store)
    if again:
        pair(store)
    with pytest.raises(AccessError):
        code(store, codes, first, started)


def test_an_answer_from_an_earlier_code_never_connects_a_newer_one(store, monkeypatch):  # noqa: F811
    earlier = pair(store, answered=False)["token"]
    pair(store, answered=False)
    with pytest.raises(AccessError):
        send(store, earlier, phone.READY, "ready")
    assert not phone.connected(store)


def test_a_pairing_whose_certificate_ended_is_not_a_connection(store):  # noqa: F811
    pair(store)
    assert phone.connected(store)
    certificate(store, lasts=-1)
    assert not phone.connected(store)
    certificate(store)
    assert phone.connected(store)
    (store.root / "phone/certificate.pem").unlink()  # As after restoring a backup, which has only the records.
    assert not phone.connected(store)


def test_a_request_continues_after_the_phone_is_connected_again(store, monkeypatch):  # noqa: F811
    broker = Broker(store)
    first, = exported_accounts(broker, 1)
    pair(store)
    website.connect_method(store, {"account": first, "method": "sms", "consent": True}, choice=website.PHONE)
    stops = iter(["phone_not_paired", None])

    def read(account, operation, spec, **_):
        if reason := next(stops):
            raise AccessError("NEEDS_USER", reason, "sms")
        return {"authenticated": True}
    monkeypatch.setattr(broker.browser, "read", read)
    phone.disconnect(store)
    task = broker.submit("test", AgentTaskRequest.model_validate({
        "key": "again", "session_site": store.config().accounts[first].label,
        "steps": [{"account": first, "operation": "session"}]}))["task_id"]
    broker.advance(task)
    website.methods_ready(store)
    assert broker.task("test", task)["status"] == "NEEDS_USER" and store.pending(first)
    pair(store)  # The answer from the phone ends this stop, once.
    assert not store.pending(first)
    broker.advance(task)
    assert broker.task("test", task)["status"] == "COMPLETED"


def test_the_connection_test_says_that_it_needs_its_own_pairing(store):  # noqa: F811
    from account_access import phone_test
    broker = Broker(store)
    phone_test.configure(broker, "+15550100")
    relay = phone.PhoneRelay(store)
    relay.start = lambda **_: None
    relay.ip, relay.fingerprint, relay.server = "192.168.1.9", "a" * 64, type("Server", (), {"server_port": 4443})()
    relay.pair(phone_test.SOURCE)
    assert phone_test.view(store)["pairing_prepared"]
    pair(store)  # The phone replaced the earlier pairing, and it ignores a message without a sign-in word.
    assert not phone_test.view(store)["pairing_prepared"]
    with pytest.raises(AccessError) as refused:
        phone_test.start(broker)
    assert refused.value.reason == "phone_not_paired"


ORDINARY = [
    ("55512", body) for body in (
        "Your Fictional Store verification code is: 482913", "Fictional Store: 482913 is your verification code",
        "Your Fictional Store one-time password is 482913", "Use verification code 482913 for Fictional Store authentication.",
        "Use 482913 to verify your Fictional Store account.", "Use 482913 to sign in to Fictional Store", "Fictional Store verification: 482913",
        "Welcome to Fictional Store! Your code is 482913", "Fictional Store\nYour verification code is 482913",
        "(Fictional Store) Your code is 482913", "Fictional Store \u2013 your code is 482913", "Hi Dana: your Fictional Store code is 482913",
        "Security alert: your Fictional Store code is 482913", "Sign in to Fictional Store: your code is 482913",
        "482913 is your verification code from Fictional Store. If you did not request it, delete this message.",
        "Your Fictional Store code is 482913. If this was not you, reset your password.",
        "FS-482913 is your Fictional Store verification code", "<#> 482913 is your Fictional Store code\nFA+9qCX9VSu",
        "Your Fictional Store code is 482913, sent to your registered phone.", "Fictional Store: your code is #482913 ".replace("#", ""))
] + [("FictStore", "Your Fictional Store code is 482913"), ("Fictional Store IL", "Your code is 482913"),
     ("FictionalStor", "Your Fictional Store code is 482913"), ("Fictional Store Support", "482913 is your code. Don't share it with anyone, including our staff."),
     ("55512", "YOUR FICTIONAL STORE CODE IS 482913"), ("55512", "Your Fictional Store Verification Code is 482913"),
     ("55512", "Your Fictional Store One-Time Password is 482913"), ("55512", "482913 is your Fictional Store code for the phone ending in 4417"),
     ("FictionalStore", "Use 482913 to sign in"), ("FictionalStore", "\u05e1\u05d9\u05e1\u05de\u05d4 \u05d7\u05d3 \u05e4\u05e2\u05de\u05d9\u05ea: 482913")]


def phone_sends(body):
    """The rules of the phone app itself, read from its source."""
    import re
    source = (Path(__file__).parents[1] / "android/app/src/com/fainir/accountaccess/SignInMessage.java").read_text()
    rules = {}
    for name, value in re.findall(r"Pattern ([A-Z]+)=Pattern\.compile\((.*?)(?:,FLAGS)?\);", source, re.DOTALL):
        text = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', value))
        rules[name] = re.compile(text.encode("latin-1", "backslashreplace").decode("unicode_escape"), re.IGNORECASE if name in ("WORDS", "OTHER", "CHANGE", "ADVICE") else 0)
    rest = rules["ADVICE"].sub(" ", body)
    return bool(len(body) <= 1000 and rules["WORDS"].search(body) and not rules["OTHER"].search(rest) and not rules["CHANGE"].search(rest)
                and rules["NUMBER"].search(rules["PREFIX"].sub("", body)))


@pytest.mark.parametrize("sender,body", ORDINARY)
def test_ordinary_sign_in_messages_leave_the_phone_and_are_used(sender, body):
    assert phone_sends(body) and leaves_phone(body) and website_text_code(sender, body, SHOP) == "482913"


@pytest.mark.parametrize("body", [
    # A bank approves a payment at this shop. It can name itself in a link, an address, a prefix or an ordinary word.
    "Your one-time passcode is 482913, Brightmart. Help: https://other-bank.example/otp",
    "Your OTP is 482913 - Brightmart. Questions? help@other-bank.example",
    "Use one-time passcode 482913 to confirm Brightmart",
    "Your one-time passcode for Brightmart is 482913",
    "סיסמה חד פעמית לאתר Brightmart: 482913",
    "BT-482913 is your verification code for Brightmart",
    "[365] 482913 is your verification code for Brightmart",
    "365 - 482913 is your verification code for Brightmart",
    "[One] 482913 is your verification code for Brightmart",
    "Current - 482913 is your verification code for Brightmart",
    "482913 is your verification code for Brightmart. Current",
    "482913 is your ONE verification code for Brightmart",
    # Another company whose name begins or ends with this one's.
    "Your Brightmart mobile verification code is 482913",
    "Brightmart mobile: your code is 482913",
    "Your Brightmart® Mobile code is 482913",
    "Brightmart/One: your code is 482913",
    "Brightmart, One: your code is 482913",
])
def test_a_shop_named_in_another_companys_message_supplies_nothing(body):
    assert website_text_code("55512", body, "brightmart.example") is None


@pytest.mark.parametrize("body", [
    "Brightmart Verification Code: 482913", "Brightmart OTP: 482913", "Your Brightmart code is 482913",
    "Your Brightmart 2-Step Verification code is 482913", "Your Brightmart 6-digit code is 482913",
    "Your 6-digit verification code for Brightmart is 482913", "482913 is your verification code for Brightmart",
    "Your Brightmart One-Time Password is 482913", "482913 is your Brightmart code. No one from our team will ask you for it.",
    "DO NOT SHARE: 482913 is your Brightmart code", "482913 is your Brightmart code for the phone ending in *4417",
    "Your Brightmart code is 482913. Msg & data rates may apply. Reply STOP to cancel.",
    "קוד הכניסה לאתר Brightmart: 482913", "קוד האימות שלך ב-Brightmart הוא 482913", "קוד האימות שלך עבור Brightmart הוא 482913",
])
def test_common_wordings_for_a_one_word_name_supply_their_code(body):
    assert leaves_phone(body) and website_text_code("55512", body, "brightmart.example") == "482913"


@pytest.mark.parametrize("sender, body, domain, code", [
    ("Brightmart.com", "Your code is 482913", "brightmart.com", "482913"),
    ("Brightmart.net", "Your code is 482913", "brightmart.com", None),
    # A common noun proves nothing by itself, but with the website's address it does.
    ("Parcel", "Your parcel.example code is 482913", "parcel.example", "482913"),
    ("Parcel", "Your code is 482913", "parcel.example", None),
    ("55512", "Your Pharmacy code is 482913", "pharmacy.example", None),
    ("55512", "Your Kiwi code is 482913", "example-shop.kiwi.nz", None),
    ("55512", "Your Example Shop code is 482913", "example-shop.kiwi.nz", "482913"),
    # A shortened sender can be another company that begins the same way.
    ("AmerEx", "482913 is your verification code for American Example Shop", "american-example-shop.com", None),
    ("AmerEx", "Your American Example Shop code is 482913", "american-example-shop.com", "482913"),
])
def test_who_sent_a_message_counts_only_as_far_as_it_proves(sender, body, domain, code):
    assert website_text_code(sender, body, domain) == code


def test_a_site_under_an_ending_like_bank_in_keeps_its_own_name():
    assert website_text_code("55512", "Your Examplebank code is 482913", "examplebank.bank.in") == "482913"


@pytest.mark.parametrize("template", ["Your Example code is {code}. Delete this message after use.", "Example login code {code}. Receipt follows"])
def test_an_exact_message_the_phone_would_drop_is_refused_when_saved(store, template):  # noqa: F811
    assert not phone_sends(template.replace("{code}", "482913"))
    with pytest.raises(AccessError) as refused:
        exact(store, template)
    assert refused.value.reason == "invalid_login_message"


def test_saving_one_message_never_restarts_another_website(store, monkeypatch):  # noqa: F811
    broker = Broker(store)
    first, second = exported_accounts(broker, 2)
    pair(store)
    website.connect_method(store, {"account": first, "method": "sms", "consent": True}, choice=website.PHONE)

    def read(account, operation, spec, **_):
        raise AccessError("NEEDS_USER", "login_code_not_received", "sms")
    monkeypatch.setattr(broker.browser, "read", read)
    task = broker.submit("test", AgentTaskRequest.model_validate({
        "key": "first", "session_site": store.config().accounts[first].label,
        "steps": [{"account": first, "operation": "session"}]}))["task_id"]
    broker.advance(task)
    website.connect_method(store, {"account": second, "method": "sms", "consent": True, "sender": "55512",
                                   "template": "Use {code} as your sign-in code"})
    assert store.pending(first)
    pair(store)  # A newly connected phone is a new chance for each of them, once.
    assert not store.pending(first)


def test_an_interrupted_first_answer_is_finished_by_the_next_one(store, monkeypatch):  # noqa: F811
    account = exact(store)
    token = pair(store, answered=False)["token"]
    with monkeypatch.context() as busy:
        busy.setattr(phone, "serve_approved", lambda _: (_ for _ in ()).throw(AccessError("RETRYABLE", "busy")))
        with pytest.raises(AccessError):
            send(store, token, phone.READY, "ready")
    assert not (store.get("source:" + account + "-sms") or {}).get("enabled")
    send(store, token, phone.READY, "ready", "again")
    assert store.get("source:" + account + "-sms")["enabled"] is True


def test_both_copies_of_the_phone_rule_agree():
    import inspect
    bodies = [body for _, body in ORDINARY] + PURPOSES + ["Dinner at 1930?", "Your order 482913 has shipped", "Password reset code: 482913", "Promo code 482913",
              "Log in to see order #482913", "Your code will arrive soon", "code 482,913", "Your code window closes at 12:3045", "x" * 1001 + " code 482913"]
    bodies += [mark.args[1][n][1] for mark in test_any_other_message_supplies_nothing.pytestmark for n in range(len(mark.args[1]))
               if isinstance(mark.args[1][n][1], str)]
    assert len(bodies) > 60 and inspect.isfunction(leaves_phone)
    for body in bodies:
        assert phone_sends(body) == leaves_phone(body), body


@pytest.mark.parametrize("template", ["Use {code} to sign in to Example", "Example code is E-{code}", "Your Example code is #{code}",
                                      "Example login code:{code}", "Your Example code is {code}. If you did not ask for it, delete this message"])
def test_an_exact_message_the_mac_accepts_also_leaves_the_phone(template):
    assert website.message_source("55512", template) and phone_sends(template.replace("{code}", "482913"))
    assert not phone_sends("Dinner at 1930?") and not phone_sends("Password reset code: 482913")


def real(store):  # noqa: F811
    relay = phone.PhoneRelay(store)
    payload = relay.pair(website.PHONE)
    ready = {"id": "ready", "sender": phone.READY, "recipient": "paired-android-phone", "body": "ready", "received_at": time.time()}
    assert over_wifi(store, payload, ready) == (200, {"status": "RECEIVED"})
    return relay, payload, ready


def test_an_ended_exact_pairing_never_repeats_a_sign_in(store, monkeypatch):  # noqa: F811
    broker = Broker(store)
    account, = exported_accounts(broker, 1)
    website.connect_method(store, {"account": account, "method": "sms", "consent": True, "sender": "55512",
                                   "template": "Use {code} as your sign-in code"})
    relay = phone.PhoneRelay(store)
    relay.start = lambda **_: None
    relay.ip, relay.fingerprint, relay.server = "192.168.1.9", "a" * 64, type("Server", (), {"server_port": 4443})()
    store.put("phone-listener", {"expires": time.time() + 60})
    relay.pair(account + "-sms")
    opened = []

    def read(account, operation, spec, **_):
        opened.append(account)
        raise AccessError("NEEDS_USER", "phone_not_paired", "sms")
    monkeypatch.setattr(broker.browser, "read", read)
    task = broker.submit("test", AgentTaskRequest.model_validate({
        "key": "loop", "session_site": store.config().accounts[account].label,
        "steps": [{"account": account, "operation": "session"}]}))["task_id"]
    for expires in (60, 60, -1, -1):
        store.put("phone-listener", {"expires": time.time() + expires})
        broker.advance(task)
        website.methods_ready(store)
        website.connect_waiting(store)
    assert len(opened) == 1 and store.pending(account)
    assert not phone.paired(store, account + "-sms")


def test_a_new_certificate_ends_every_earlier_pairing(store, network):  # noqa: F811
    account = exact(store)
    relay = phone.PhoneRelay(store)
    try:
        relay.pair(account + "-sms")
        assert phone.paired(store, account + "-sms")
        relay.pair(website.PHONE)  # Nobody scanned it yet, but the phone no longer trusts this Mac.
        assert not phone.paired(store, account + "-sms") and not phone.connected(store)
    finally:
        relay.close()


def test_the_owner_can_pair_again_on_another_network(store, network):  # noqa: F811
    relay, payload, ready = real(store)
    try:
        assert phone.connected(store) and not phone.away(store)
        network.address = "192.168.99.21"
        assert phone.away(store)
        with pytest.raises(AccessError):
            relay.ensure_ready()
        network.address = "192.168.99.20"
        relay.ensure_ready()  # Coming back needs nothing.
        assert not phone.away(store) and phone.connected(store)
        network.address = "192.168.99.21"
        assert relay.pair(website.PHONE)["url"].startswith("https://192.168.99.21:")
        assert not phone.away(store) and not phone.connected(store)
    finally:
        relay.close()


def test_the_phone_learns_that_its_pairing_ended(store, network):  # noqa: F811
    relay, payload, ready = real(store)
    try:
        phone.disconnect(store)
        assert over_wifi(store, payload, ready) == (401, {"status": "DENIED"})
    finally:
        relay.close()


def test_saving_a_message_again_is_a_yes_and_continues_the_request(store, monkeypatch):  # noqa: F811
    from account_access.factors import revoke
    broker = Broker(store)
    account, = exported_accounts(broker, 1)
    reviewed = {"account": account, "method": "sms", "consent": True, "sender": "55512", "template": "Use {code} as your sign-in code"}
    website.connect_method(store, reviewed)
    pair(store)
    revoke(store, account + "-sms")
    results = iter(["login_code_not_received", None])

    def read(account, operation, spec, **_):
        if reason := next(results):
            raise AccessError("NEEDS_USER", reason, "sms")
        return {"authenticated": True}
    monkeypatch.setattr(broker.browser, "read", read)
    task = broker.submit("test", AgentTaskRequest.model_validate({
        "key": "again", "session_site": store.config().accounts[account].label,
        "steps": [{"account": account, "operation": "session"}]}))["task_id"]
    broker.advance(task)
    assert store.pending(account)
    website.connect_method(store, reviewed)
    assert not store.pending(account)
    broker.advance(task)
    assert broker.task("test", task)["status"] == "COMPLETED"
    codes, started = begin(store, account)
    codes.finish(account + "-sms", started)


def test_opening_the_phone_app_again_never_repeats_a_sign_in(two):
    store, token, (first, _) = two  # noqa: F811
    with store.db() as db:
        columns = [row[1] for row in db.execute("PRAGMA table_info(challenges)")]
        assert {"account", "kind", "reason", "resolved"} <= set(columns)
    before = store.get("source-generation:" + first + "-sms")
    send(store, token, phone.READY, "ready", "again")
    assert store.get("source-generation:" + first + "-sms") == before


def test_a_code_through_the_one_pairing_confirms_that_message_too(store):  # noqa: F811
    account = exact(store)
    token = pair(store)["token"]
    codes, started = begin(store, account)
    send(store, token, "55512", "Use 482913 as your sign-in code")
    key = account + "-sms"
    assert store.get("phone-delivery:" + key) == store.get("source-generation:" + key)
