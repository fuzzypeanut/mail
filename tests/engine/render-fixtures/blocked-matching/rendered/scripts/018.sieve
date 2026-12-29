require ["fileinto", "mailbox", "imap4flags"];
if anyof (
 address :is :all "from" [
  "kkk@example.test",
  "Kkk@example.test",
  "kKk@example.test",
  "KKk@example.test",
  "kkK@example.test",
  "KkK@example.test",
  "kKK@example.test",
  "KKK@example.test"
 ],
 allof (exists "from", anyof (
  not address :matches :domain "from" "*",
  address :contains :domain "from" [" ", "!", "\"", "#", "$", "%", "&", "'", "(", ")", "*", "+", ",", "/", ":", ";", "<", "=", ">", "?", "@", "[", "]", "^", "`", "{", "|", "}", "~"],
  header :matches "from" ["*,*", "*;*", "*<*<*", "*>*@*"],
  allof (header :matches "from" ["*@*@*"], not header :matches "from" ["*<*"])
 ), header :matches "from" [
  "*kkk@example.test*",
  "*Kkk@example.test*",
  "*kKk@example.test*",
  "*KKk@example.test*",
  "*kkK@example.test*",
  "*KkK@example.test*",
  "*kKK@example.test*",
  "*KKK@example.test*"
 ]),
 address :contains :domain "from" ["。", "．", "｡", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", "　"],
 header :matches "from" ["*<*@*\\\\*"],
 allof (header :matches "from" ["*@*\\\\*"], not header :matches "from" ["*<*"])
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
