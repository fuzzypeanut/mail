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
 allof (exists "from", anyof (
  not address :matches :domain "from" "*",
  address :contains :domain "from" [" ", "!", "\"", "#", "$", "%", "&", "'", "(", ")", "*", "+", ",", "/", ":", ";", "<", "=", ">", "?", "@", "[", "]", "^", "`", "{", "|", "}", "~"],
  header :matches "from" ["*,*", "*;*", "*<*<*", "*>*@*"],
  allof (header :matches "from" ["*@*@*"], not header :matches "from" ["*<*"])
 ), header :matches "from" [
  "*@*all-levels.test*",
  "*@*blocked-second.test*"
 ]),
 address :contains :domain "from" ["。", "．", "｡", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", "　"],
 header :matches "from" ["*<*@*\\\\*"],
 allof (header :matches "from" ["*@*\\\\*"], not header :matches "from" ["*<*"])
) {
 addflag "$fp_blocked_organization";
}
