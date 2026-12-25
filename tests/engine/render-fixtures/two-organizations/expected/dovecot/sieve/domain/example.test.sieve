require ["fileinto", "mailbox", "imap4flags"];
if anyof (
 address :is :all "from" [
  "seller@shop.test"
 ],
 address :is :domain "from" [
  "blocked-organization.test"
 ],
 address :matches :domain "from" [
  "*.blocked-organization.test"
 ]
) {
 addflag "$fp_blocked_organization";
 fileinto :create "Junk";
 stop;
}
