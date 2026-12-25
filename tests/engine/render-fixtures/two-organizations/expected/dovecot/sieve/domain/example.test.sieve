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
 ],
 allof (exists "from", not address :matches :domain "from" "*"),
 address :contains :domain "from" ["。", "．", "｡"]
) {
 addflag "$fp_blocked_organization";
 fileinto :create "Junk";
 stop;
}
