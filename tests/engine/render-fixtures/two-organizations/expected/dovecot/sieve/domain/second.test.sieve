require ["fileinto", "mailbox", "imap4flags"];
if anyof (
 address :is :domain "from" [
  "blocked-second.test"
 ],
 address :matches :domain "from" [
  "*.blocked-second.test"
 ],
 allof (exists "from", not address :matches :domain "from" "*"),
 address :contains :domain "from" ["。", "．", "｡"]
) {
 addflag "$fp_blocked_organization";
 fileinto :create "Junk";
 stop;
}
