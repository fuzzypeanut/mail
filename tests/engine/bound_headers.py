"""Messages from another server whose header names a mailbox by an internal address, in the ways Postfix reads as one
(tests/engine-render.sh, "a message is bound to its mailbox"; PRD 0093, piece 8c-31). The transport writes an internal
sender address as the member's address when a message leaves it, in the headers too, so none of these may be taken.

  python -I bound_headers.py IDENTIFIER RECIPIENT

A message inside the message is not rewritten, and a member who passes on a return encloses one that names an
identifier: it is taken (Subject: bound-enclosed).

A subject, a reference and the name of an attachment are nobody's address and are not rewritten: they are taken too
(bound-mentioned).

Prints one line for each form that was not refused, then "REFUSED n of m". Exit 3 when the transport could not be
reached or a recipient was refused. Standard library only. Synthetic names under .test."""
import smtplib
import sys


# The headers that the pinned transport rewrites.
ADDRESSED = ("Apparently-To", "Cc", "Disposition-Notification-To", "Errors-To", "From", "Mail-Followup-To", "Reply-To", "Resent-Cc",
             "Resent-From", "Resent-Reply-To", "Resent-Sender", "Resent-To", "Return-Receipt-To", "Sender", "To")


def forms(mailbox):
    for domain in ("mailbox.invalid", "sender.mailbox.invalid"):
        address = f"{mailbox}@{domain}"
        for name in ADDRESSED:
            yield name, f"<{address}>"
        yield "From", address
        yield "From", f"Someone <{address.upper()}>"
        yield "From", f"<@relay.peer.test:{address}>"
        yield "From", f"<{address}.>"
        yield "From", f"a@peer.test, <{address}>"
        yield "Cc", f"group: {address};"
    at = f"{mailbox}@sender."
    yield "From", f"<{at}mailbox. invalid>"
    yield "From", f"<{at}mailbox.\r\n invalid>"
    yield "From", f"<{mailbox}\r\n @\r\n\tsender.mailbox.invalid>"
    yield "From", f"<{at}(x)mailbox(y).invalid>"
    yield "From", f"<{at}mail(x)box.invalid>"
    yield "From", f"<{at}mail(a(b)c)box.invalid>"
    yield "From", f"<{at}mail(a\\)b)box.invalid>"
    yield "From", f'<{at}"mailbox".invalid>'
    yield "From", f'<{at}"mail""box".invalid>'
    yield "From", f'<{mailbox}@"sender.mailbox.invalid">'
    yield "From", f"<{at}mail\\box.invalid>"
    yield "From", f"<{mailbox}%sender.mailbox.invalid>"
    yield "From", f'<{mailbox}%sender.mail"box".invalid>'
    yield "From", f"<sender.mailbox.invalid!{mailbox}>"
    yield "From", f"<sender.mail(a(b)c)box.invalid!{mailbox}>"


def main(argv):
    mailbox, recipient = argv[1:3]
    refused = total = 0
    session = None
    try:
        for name, value in forms(mailbox):
            # The transport ends a session after 20 refusals, and slows it after 10.
            if total % 8 == 0:
                if session:
                    session.quit()
                session = smtplib.SMTP("127.0.0.1", 2525, local_hostname="mx.peer.test", timeout=30)
                session.ehlo()
            total += 1
            session.mail("forger@peer.test")
            if session.rcpt(recipient)[0] != 250:
                print(f"RECIPIENT refused at form {total}")
                return 3
            code, _ = session.data(f"{name}: {value}\r\nSubject: bound-forged\r\n\r\nSynthetic.\r\n".encode())
            if code == 550:
                refused += 1
            else:
                print(f"TAKEN {code} {name}: {value!r}")
        session.mail("forger@peer.test")
        session.rcpt(recipient)
        address = f"{mailbox}@sender.mailbox.invalid"
        code, _ = session.data((f"Subject: bound-mentioned <{address}>\r\nReferences: <{address}>\r\nIn-Reply-To: <{address}>\r\nMIME-Version: 1.0\r\n"
                                f'Content-Type: text/plain; name="{address}"\r\n\r\nSynthetic.\r\n').encode())
        print(f"MENTIONED {code}")
        session.mail("forger@peer.test")
        session.rcpt(recipient)
        code, _ = session.data(('Subject: bound-enclosed\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="b"\r\n\r\n--b\r\n'
                                f"Content-Type: message/rfc822\r\n\r\nReturn-Path: <{mailbox}@sender.mailbox.invalid>\r\nSubject: enclosed\r\n\r\nSynthetic.\r\n--b--\r\n").encode())
        print(f"ENCLOSED {code}")
        session.quit()
    except (smtplib.SMTPException, OSError) as error:
        print(f"FAILED {error!r}")
        return 3
    print(f"REFUSED {refused} of {total}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
