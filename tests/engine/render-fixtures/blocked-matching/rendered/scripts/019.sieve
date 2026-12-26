require ["fileinto", "mailbox", "imap4flags"];
if anyof (
 allof (
  address :matches :all "from" ["??????????????@example.test"],
  address :matches :all "from" ["å*", "Å*"],
  address :matches :all "from" ["??ä*", "??Ä*"],
  address :matches :all "from" ["????ö*", "????Ö*"],
  address :matches :all "from" ["??????ü*", "??????Ü*"],
  address :matches :all "from" ["????????é*", "????????É*"],
  address :matches :all "from" ["??????????ø*", "??????????Ø*"],
  address :matches :all "from" ["????????????æ*", "????????????Æ*"]
 ),
 allof (exists "from", not address :matches :domain "from" "*", header :matches "from" [
  "*åäöüéøæ@example.test*",
  "*ÅÄÖÜÉØÆ@example.test*"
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
