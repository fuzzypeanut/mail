require ["fileinto", "mailbox", "imap4flags"];
if anyof (
 address :is :all "from" [
  "o\"quote\\slash@blocked-server.test",
  "pest@blocked-server.test"
 ],
 address :is :domain "from" [
  "all-levels.test",
  "blocked-server.test"
 ],
 address :matches :domain "from" [
  "*.all-levels.test",
  "*.blocked-server.test"
 ],
 allof (exists "from", anyof (
  not address :matches :domain "from" "*",
  address :contains :domain "from" [" ", "!", "\"", "#", "$", "%", "&", "'", "(", ")", "*", "+", ",", "/", ":", ";", "<", "=", ">", "?", "@", "[", "]", "^", "`", "{", "|", "}", "~"],
  header :matches "from" ["*,*", "*;*", "*<*<*", "*>*@*"],
  allof (header :matches "from" ["*@*@*"], not header :matches "from" ["*<*"])
 ), header :matches "from" [
  "*@*all-levels.test*",
  "*@*blocked-server.test*",
  "*o\"quote\\\\slash@blocked-server.test*",
  "*pest@blocked-server.test*"
 ]),
 address :contains :domain "from" ["。", "．", "｡", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", "　"],
 header :matches "from" ["*<*@*\\\\*"],
 allof (header :matches "from" ["*@*\\\\*"], not header :matches "from" ["*<*"])
) {
 addflag "$fp_blocked_server";
}
