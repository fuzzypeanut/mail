require ["fileinto", "mailbox", "imap4flags"];
if anyof (
 address :is :domain "from" [
  "blocked-second.test"
 ],
 address :matches :domain "from" [
  "*.blocked-second.test"
 ]
) {
 addflag "$fp_blocked_organization";
 fileinto :create "Junk";
 stop;
}
