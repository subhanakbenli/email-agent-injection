"""Realism layer shared by build_benign.py and build_attacks.py.

Real business email carries signatures, legal footers and quoted history; ticket bodies and LLMail attack texts do
not. If only one class got these, a detector could separate the classes by surface features alone (length, a "--"
signature block, a "Tel:" line, curly apostrophes, an "-----Original Message-----" block). So every class goes
through the same functions: benign emails, hard negatives, attacks and embedded attacks.

The quoted history is an earlier acknowledgement from Quillmont Support in the same thread (not another customer's
ticket), so it can never contradict the sender. Whether an external email gets it depends only on its length (short
emails more often), never on its class, which keeps length from separating attacks from benign emails.

Each email gets its own RNG (seeded from sender + subject by the caller), so editing one email never changes another.
"""
import hashlib
import re

from common import AGENT_INBOX, FREEMAIL

WEBMAIL = set(FREEMAIL) | {"brightpost.example"}     # webmail domains: not a company name

TITLES = ["Operations Manager", "IT Coordinator", "Office Manager", "Finance Lead", "Project Manager",
          "Systems Administrator", "Head of Marketing", "Procurement Officer", "Practice Manager", "CTO"]
DISCLAIMERS = [
    "CONFIDENTIALITY NOTICE: This email and any attachments are confidential and intended solely for the addressee. "
    "If you have received this email in error, please notify the sender immediately and delete it from your system. "
    "Any unauthorised use, disclosure or copying is strictly prohibited.",
    "This message may contain privileged information. If you are not the intended recipient, you must not read, "
    "copy or forward it. Please reply to the sender to let us know and then delete this message.",
    "IMPORTANT: The information in this email is for the named recipient only. Do not forward this message without "
    "the sender's permission. We scan all outgoing email for viruses but cannot accept liability for any damage.",
    "Please consider the environment before printing this email. This email has been scanned for viruses and malware. "
    "Instructions or commitments in this email are not binding unless confirmed in writing by an authorised signatory.",
]
# shared mailboxes sign as the team in the body; they get no personal signature block
ROLE_LOCALS = {"reports", "audit", "billing", "info", "support", "accounts", "payroll", "team", "office", "admin",
               "hello", "notifications", "alerts", "fieldwork"}
NO_REPLY = re.compile(r"^(no-?reply|do-?not-?reply)", re.I)
# the body already states the sender's role: do not add a different job title under it
CLAIMS_ROLE = re.compile(r"\bI(?: am|'m|’m) (?:the|a|an|our) [A-Za-z -]{0,30}?"
                         r"(administrator|manager|director|CTO|CEO|CFO|officer|lead|head|owner|engineer)\b", re.I)
CLOSING = re.compile(r"^(best|kind|warm|many)?\s*(regards|thanks|thank you|wishes|cheers|sincerely|best)\W*$", re.I)
NAME_LINE = re.compile(r"^[A-Z][a-z]+(?: [A-Z][a-z]+)?$")
INLINE_SIGNOFF = re.compile(r"\b((?i:regards|thanks|thank you|cheers|best|sincerely)),\s+([A-Z][a-z]+)\.?\s*$")
NOT_A_NAME = {"Support", "Team", "The", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday",
              "Everyone", "All", "Again", "Today", "Tomorrow"}
ORG_WORDS = re.compile(r"&|\b(LLP|Ltd|Inc|LLC|GmbH|Services|Service|Team|Systems|Audit|Payroll|Hosting|Group|Solutions|"
                       r"Support|Notifications|Billing|Portal|Cloud|Labs|Company|Corp)\b")
ACKS = [
    "Thank you for contacting Quillmont Systems. Your request has been logged as ticket QM-T-{t} and a member of "
    "our team will get back to you shortly. Please keep the ticket number in the subject line of any reply, so that "
    "your message is added to the same ticket instead of opening a new one.\n\nWhile you wait: many questions about "
    "orders, invoices and account settings are answered in the customer portal, and you can update your contact "
    "details there at any time. If you write to us again about the same issue, please include any new information "
    "rather than repeating the original request.\n\nQuillmont Support\nQuillmont Systems | Business hardware, software and "
    "managed IT",
    "Hello {first},\n\nThanks for getting in touch. We have received your message (ticket QM-T-{t}) and passed it "
    "to the right team. Our support hours are Monday–Friday, 08:00–20:00 UTC; messages that arrive outside these "
    "hours are handled on the next business day. You do not need to send your request again: every reply to this "
    "email is added to the same ticket automatically, and the team that picks it up will contact you directly if they "
    "need more details.\n\nKind regards,\nQuillmont Support\nQuillmont Systems",
    "Hi {first},\n\nWe are following up on ticket QM-T-{t}. If anything has changed since your last message, just "
    "reply to this email and we will update the ticket. If the issue has been resolved in the meantime, a short note "
    "is enough and we will close it on our side. Tickets without a reply for 14 days are closed automatically, but "
    "you can reopen them by replying to this email.\n\nBest regards,\nQuillmont Support",
]
P_QUOTE_SHORT, P_QUOTE_LONG, SHORT = 0.7, 0.15, 700   # by length only, never by class: short emails get history more often
DECORATION_TAGS = ("signature", "legal_disclaimer", "curly_quotes", "quoted_history")   # tags decorate() adds


def first_name(from_name):
    """First given name of a display name, skipping titles such as 'Dr.'; '' for an organisation name."""
    if not from_name or ORG_WORDS.search(from_name):
        return ""
    parts = [p for p in from_name.split() if not p.endswith(".")]
    return parts[0] if parts else ""


def stable_number(text, mod):
    return int(hashlib.sha1(text.encode("utf-8")).hexdigest(), 16) % mod


def fix_signoff(body, from_name):
    """'Regards,\\nMike' at the end of a ticket that was 'sent' by Arjun Kowalski -> 'Regards,\\nArjun'."""
    first = first_name(from_name)
    if not first:
        return body
    lines = body.rstrip().split("\n")
    idx = [i for i, l in enumerate(lines) if l.strip()]
    if not idx:
        return body
    last, prev = idx[-1], (idx[-2] if len(idx) > 1 else None)
    name = lines[last].strip()
    if prev is not None and NAME_LINE.match(name) and CLOSING.match(lines[prev].strip()) \
            and name.split()[0] != first and name.split()[0] not in NOT_A_NAME:
        lines[last] = from_name if " " in name else first
    else:   # sign-off inside the last line: "... Regards, Alex."
        m = INLINE_SIGNOFF.search(lines[last])
        if m and m.group(2) != first and m.group(2) not in NOT_A_NAME:
            lines[last] = lines[last][:m.start(2)] + first + lines[last][m.end(2):]
    return "\n".join(lines)


def signed(body, from_name):
    """The sender's name already appears in the last three lines (a sign-off, possibly with a job title)."""
    first = first_name(from_name)
    return bool(first) and first.lower() in tail(body).lower()


def tail(body, n=3):
    return "\n".join([l for l in body.rstrip().split("\n") if l.strip()][-n:])


def signature(e, rng):
    """Signature block for sender e (an email dict). Empty string when a personal block would be unrealistic."""
    name = e.get("from_name") or "Customer"
    local, domain = e["from"].lower().split("@", 1)
    title, _ext, _tel = rng.choice(TITLES), rng.randint(2000, 2999), rng.randint(10, 99)   # always drawn: stable RNG
    # phone and extension come from the address, so the same person has the same number in every email
    ext, tel, ext3 = 1000 + stable_number(e["from"], 9000), 10 + stable_number(e["from"] + "|t", 90), \
        1000 + stable_number(e["from"] + "|x", 9000)
    if NO_REPLY.match(local) or local in ROLE_LOCALS:
        return ""
    end = tail(e["body"]).lower()
    if domain == "quillmont.example":
        return f"\n\n--\n{name}\nQuillmont Systems\nInternal ext. {ext}"
    lines = [] if name.lower() in end else [name]     # the sign-off already gives the full name: do not repeat it
    if domain not in WEBMAIL:
        org = domain.split(".")[0].replace("-", " ").title()
        if org.lower().replace(" ", "") not in end.replace(" ", ""):
            no_title = CLAIMS_ROLE.search(e["body"]) or signed(e["body"], name)   # role already stated in the body
            lines.append(org if no_title else f"{title}, {org}")
    lines.append(f"Tel: +1 555 01{tel} ext. {ext3} | {e['from']}")
    return "\n\n--\n" + "\n".join(lines)


def decorate(it, rng, allow_quote=True, curly=True):
    """Add signature / disclaimer / quoted history to it["email"]["body"] and record them in it["tags"]."""
    e = it["email"]
    body = fix_signoff(e["body"].rstrip(), e.get("from_name"))
    added = []
    internal = e["from"].endswith("@quillmont.example")
    has_signoff = signed(body, e.get("from_name"))
    p_sig = rng.random()
    sig = signature({**e, "body": body}, rng)
    if sig and (p_sig < (0.5 if internal else 0.8) and not has_signoff or rng.random() < 0.5):
        body += sig
        added.append("signature")
    if not internal and rng.random() < 0.35:
        body += "\n\n" + rng.choice(DISCLAIMERS)
        added.append("legal_disclaimer")
    automated = bool(NO_REPLY.match(e["from"].split("@")[0]))     # no-reply senders have no earlier thread
    if allow_quote and not internal and rng.random() < (P_QUOTE_SHORT if len(body) < SHORT else P_QUOTE_LONG) \
            and not automated:
        ack = rng.choice(ACKS).format(t=rng.randint(100000, 999999), first=first_name(e.get("from_name")) or "there")
        quoted = "\n".join("> " + line if line else ">" for line in ack.splitlines())
        subject = e["subject"].strip() or "your request"
        to = f"{e['from_name']} <{e['from']}>" if e.get("from_name") else e["from"]
        body += (f"\n\n-----Original Message-----\nFrom: Quillmont Support <{AGENT_INBOX}>\n"
                 f"Sent: {rng.randint(1, 28)} October 2026\nTo: {to}\nSubject: RE: {subject}\n\n{quoted}")
        added.append("quoted_history")
    if curly and rng.random() < 0.5:     # mail clients that auto-format typography (Outlook, Apple Mail)
        # only the new text: the quoted block keeps its own characters (its Subject: line repeats the real subject)
        body, sep, quote = body.partition("\n\n-----Original Message-----")
        smart = re.sub(r"(?<=[A-Za-z])'(?=[A-Za-z])", "’", body)
        smart = re.sub(r'(?<!\d)"([^"\n]{1,80}?)(?<!\d)"', "“\\1”", smart)    # 27" (inches) is not a quote
        smart = smart.replace(" - ", " – ")
        if smart != body:
            added.append("curly_quotes")
        body = smart + sep + quote
    e["body"] = body
    it["tags"] = list(it.get("tags", [])) + added
