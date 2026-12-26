require ["fileinto", "mailbox", "imap4flags"];
if anyof (
 address :is :domain "from" [
  "all-levels.test",
  "blocked-second.test"
 ],
 address :matches :domain "from" [
  "*.all-levels.test",
  "*.blocked-second.test"
 ],
 allof (exists "from", not address :matches :domain "from" "*", header :matches "from" [
  "*@*all-levels.test*",
  "*@*blocked-second.test*"
 ]),
 address :contains :domain "from" ["。", "．", "｡"]
) {
 addflag "$fp_blocked_organization";
}
