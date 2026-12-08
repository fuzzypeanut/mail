"""Synthetic mail traffic for the signed qualification, over TLS to the test-only mail server.

  seed                 deliver Inbox messages to alice from bob
  delivered SUBJECT    wait until bob's Inbox holds exactly one message with SUBJECT
  seed-attachment      deliver a message with a 3 MB attachment to alice; print its name and SHA-256 as JSON
  attachment SUBJECT NAME SHA256
                       wait until bob's Inbox holds SUBJECT with attachment NAME whose content has SHA256
"""
import hashlib
import json
from email.message import EmailMessage
import email
import imaplib
import smtplib
import ssl
import sys
import time

tls = ssl.create_default_context(cafile="/ca.crt")
command, *args = sys.argv[1:]
if command == "seed":
    with smtplib.SMTP_SSL("mail", 3465, context=tls, timeout=30) as smtp:
        smtp.login("bob@example.test", "bob-secret")
        plain = EmailMessage()
        plain["From"], plain["To"], plain["Subject"] = "Bob Example <bob@example.test>", "alice@example.test", "Signed plain hello"
        plain.set_content("Hello Alice, this arrived through the signed Mail installation.")
        smtp.send_message(plain)
        rich = EmailMessage()
        rich["From"], rich["To"], rich["Subject"] = "Bob Example <bob@example.test>", "alice@example.test", "Signed newsletter"
        rich.set_content("Plain alternative")
        rich.add_alternative('<p style="color:#123456">Hello <b>Alice</b></p><img src="https://tracker.invalid/pixel.gif" alt="">'
                             '<script>alert(1)</script>', subtype="html")
        smtp.send_message(rich)
    print("seeded 2 messages")
elif command == "delivered":
    subject = args[0]
    deadline = time.time() + 90
    while True:
        imap = imaplib.IMAP4_SSL("mail", 3993, ssl_context=tls)
        imap.login("bob@example.test", "bob-secret")
        imap.select("INBOX", readonly=True)
        _, found = imap.search(None, "ALL")
        subjects = []
        for number in found[0].split():
            _, data = imap.fetch(number, "(BODY.PEEK[HEADER.FIELDS (SUBJECT FROM)])")
            headers = email.message_from_bytes(data[0][1])
            subjects.append((headers["Subject"], headers["From"]))
        imap.logout()
        matches = [s for s in subjects if s[0] == subject]
        if len(matches) == 1:
            assert "alice@example.test" in matches[0][1], matches
            print(f"delivered once: {subject}")
            break
        assert len(matches) < 2, f"duplicate delivery: {matches}"
        if time.time() > deadline:
            raise SystemExit(f"not delivered: {subject} in {subjects}")
        time.sleep(2)
elif command == "seed-attachment":
    data = b"".join(hashlib.sha256(f"minutes-{i}".encode()).digest() for i in range(3_000_000 // 32))
    message = EmailMessage()
    message["From"], message["To"], message["Subject"] = "Bob Example <bob@example.test>", "alice@example.test", "Signed attachment for Files"
    message.set_content("The minutes are attached.")
    message.add_attachment(data, maintype="application", subtype="pdf", filename="minutes.pdf")
    with smtplib.SMTP_SSL("mail", 3465, context=tls, timeout=30) as smtp:
        smtp.login("bob@example.test", "bob-secret")
        smtp.send_message(message)
    print(json.dumps({"name": "minutes.pdf", "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}))
elif command == "attachment":
    subject, name, digest = args
    deadline = time.time() + 120
    while True:
        imap = imaplib.IMAP4_SSL("mail", 3993, ssl_context=tls)
        imap.login("bob@example.test", "bob-secret")
        imap.select("INBOX", readonly=True)
        _, found = imap.search(None, "ALL")
        bodies = []
        for number in found[0].split():
            _, data = imap.fetch(number, "(BODY.PEEK[])")
            message = email.message_from_bytes(data[0][1])
            if message["Subject"] == subject:
                bodies.append(message)
        imap.logout()
        if bodies:
            assert len(bodies) == 1, "duplicate delivery"
            parts = [part for part in bodies[0].walk() if part.get_filename() == name]
            assert len(parts) == 1, [part.get_filename() for part in bodies[0].walk()]
            received = hashlib.sha256(parts[0].get_payload(decode=True)).hexdigest()
            assert received == digest, (received, digest)
            print(f"delivered {name} with SHA-256 {digest}")
            break
        if time.time() > deadline:
            raise SystemExit(f"not delivered: {subject}")
        time.sleep(2)
else:
    raise SystemExit(__doc__)
