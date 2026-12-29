require ["fileinto", "mailbox", "imap4flags"];
if anyof (
 address :is :domain "from" [
  "xn--strae-oqa.test",
  "straße.test"
 ],
 address :matches :domain "from" [
  "*.xn--strae-oqa.test",
  "*.straße.test",
  "*.straẞe.test"
 ],
 allof (exists "from", not address :matches :domain "from" "*", header :matches "from" [
  "*@*xn--strae-oqa.test*",
  "*@*straße.test*",
  "*@*straẞe.test*"
 ]),
 address :contains :domain "from" ["。", "．", "｡"]
) {
 addflag "$fp_blocked_personal";
}
if hasflag :is ["$fp_blocked_server", "$fp_blocked_organization", "$fp_blocked_personal"] {
 fileinto :create "Junk";
 stop;
}
if header :is "X-Spam" "Yes" {
 addflag "$fp_spam";
 fileinto :create "Junk";
 stop;
}
