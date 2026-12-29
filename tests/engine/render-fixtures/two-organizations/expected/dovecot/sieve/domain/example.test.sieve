require ["fileinto", "mailbox", "imap4flags"];
if anyof (
 address :is :all "from" [
  "pest@all-levels.test",
  "seller@shop.test"
 ],
 address :is :domain "from" [
  "blocked-organization.test"
 ],
 address :matches :domain "from" [
  "*.blocked-organization.test"
 ],
 allof (exists "from", anyof (
  not address :matches :domain "from" "*",
  address :contains :domain "from" [" ", "!", "\"", "#", "$", "%", "&", "'", "(", ")", "*", "+", ",", "/", ":", ";", "<", "=", ">", "?", "@", "[", "]", "^", "`", "{", "|", "}", "~"],
  header :matches "from" ["*,*", "*;*", "*<*<*", "*>*@*"],
  allof (header :matches "from" ["*@*@*"], not header :matches "from" ["*<*"])
 ), header :matches "from" [
  "*@*blocked-organization.test*",
  "*pest@all-levels.test*",
  "*seller@shop.test*"
 ]),
 address :contains :domain "from" ["。", "．", "｡", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", "　"],
 header :matches "from" ["*<*@*\\\\*"],
 allof (header :matches "from" ["*@*\\\\*"], not header :matches "from" ["*<*"])
) {
 addflag "$fp_blocked_organization";
}
