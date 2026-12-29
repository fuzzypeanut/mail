"""One SMTP session that has named its recipient when the transport's lease ends (PRD 0093, E-29). Test code only;
standard library only. Run by lease.sh.

usage: python -I under-way.py ADDRESS OPEN GO
         Opens a session, names a sender and ADDRESS as the recipient, and creates the file OPEN. When the file GO is
         there it hands in the message. Succeeds only if the session was over by then and nothing was taken.
The engine is named by the TARGET_* variables of target.env.
"""
import os, smtplib, sys, time

address, opened, go = sys.argv[1:4]
session = smtplib.SMTP(os.environ["TARGET_SMTP_HOST"], int(os.environ["TARGET_SMTP_PORT"]), local_hostname="peer.test", timeout=10)
session.ehlo()
for code, said in (session.mail("peer@peer.test"), session.rcpt(address)):
    if code != 250:
        sys.exit("FAIL the transport did not take the envelope, so this shows nothing: %d %r" % (code, said))
open(opened, "w").close()
end = time.time() + 60
while not os.path.exists(go):
    if time.time() > end:
        sys.exit("FAIL nobody said when the lease was over")
    time.sleep(0.05)
try:
    code, said = session.data(b"From: peer@peer.test\r\nSubject: after the lease\r\n\r\nThis must not be taken.\r\n")
except smtplib.SMTPDataError as error:
    sys.exit("FAIL the session was still served after the lease: %d %r" % (error.smtp_code, error.smtp_error))
except (smtplib.SMTPServerDisconnected, ConnectionError):
    print("the session was over")
else:
    sys.exit("FAIL a message was taken after the lease was over: %d %r" % (code, said))
