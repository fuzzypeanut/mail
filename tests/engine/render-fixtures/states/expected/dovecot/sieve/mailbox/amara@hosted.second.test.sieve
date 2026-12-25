require ["fileinto", "mailbox", "imap4flags"];
if header :is "X-Spam" "Yes" {
 addflag "$fp_spam";
 fileinto :create "Junk";
 stop;
}
