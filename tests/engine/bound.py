"""One SMTP session with the transport of tests/engine-render.sh ("a message is bound to its mailbox"), on the loopback
address the three containers of that check share. Prints what the transport answered, one line for each step:

  AUTH code            only with --auth USER PASSWORD (the submission port, inside STARTTLS)
  RCPT address code    for each recipient
  DATA code            when a recipient was taken

  python -I bound.py PORT SENDER SUBJECT RECIPIENT... [--told] [--auth USER PASSWORD]

--told asks for a report of a delivery that succeeded (NOTIFY=SUCCESS).

Exit 0 when the session could be held, whatever was answered; 3 when the transport could not be reached.
Standard library only. Synthetic names under .test."""
import smtplib
import ssl
import sys


def main(argv):
    auth = None
    if "--auth" in argv:
        at = argv.index("--auth")
        auth, argv = argv[at + 1:at + 3], argv[:at]
    told = ["NOTIFY=SUCCESS"] if "--told" in argv else []
    argv = [word for word in argv if word != "--told"]
    port, sender, subject, recipients = int(argv[1]), argv[2], argv[3], argv[4:]
    try:
        session = smtplib.SMTP("127.0.0.1", port, local_hostname="mx.peer.test", timeout=30)
    except OSError as error:
        print(f"UNREACHABLE {error}")
        return 3
    try:
        session.ehlo()
        if auth:
            context = ssl.create_default_context()
            # The certificate is test material made for the run; what is shown here is the transport's answers.
            context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
            session.starttls(context=context)
            session.ehlo()
            try:
                print(f"AUTH {session.login(*auth)[0]}")
            except smtplib.SMTPAuthenticationError as error:
                print(f"AUTH {error.smtp_code}")
                return 0
        session.mail(sender)
        taken = False
        for recipient in recipients:
            code = session.rcpt(recipient, told)[0]
            taken = taken or code == 250
            print(f"RCPT {recipient} {code}")
        if taken:
            message = f"From: Sender <{sender}>\r\nTo: undisclosed-recipients:;\r\nSubject: {subject}\r\n\r\nSynthetic {subject}.\r\n"
            print(f"DATA {session.data(message.encode())[0]}")
    except (smtplib.SMTPException, OSError) as error:
        print(f"FAILED {error!r}")
    finally:
        try:
            session.quit()
        except (smtplib.SMTPException, OSError):
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
