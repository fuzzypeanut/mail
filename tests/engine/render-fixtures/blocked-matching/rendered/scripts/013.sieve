require ["fileinto", "mailbox", "imap4flags"];
if anyof (
 allof (
  address :matches :all "from" ["??????????@example.test"],
  address :matches :localpart "from" ["å????????", "Å????????"],
  address :matches :localpart "from" ["??ä??????", "??Ä??????"],
  address :matches :localpart "from" ["????ö????", "????Ö????"],
  address :matches :localpart "from" ["??????ü??", "??????Ü??"],
  address :matches :localpart "from" ["????????é", "????????É"]
 ),
 allof (exists "from", not address :matches :domain "from" "*", header :matches "from" [
  "*åäöüé@example.test*",
  "*ÅÄÖÜÉ@example.test*"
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
