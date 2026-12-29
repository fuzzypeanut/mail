require ["fileinto", "mailbox", "imap4flags"];
if anyof (
 allof (
  address :matches :all "from" ["??????????@example.test"],
  address :matches :localpart "from" ["α????????", "Α????????"],
  address :matches :localpart "from" ["??α??????", "??Α??????"],
  address :matches :localpart "from" ["????α????", "????Α????"],
  address :matches :localpart "from" ["??????α??", "??????Α??"],
  address :matches :localpart "from" ["????????ς", "????????Σ"]
 ),
 allof (exists "from", not address :matches :domain "from" "*", header :matches "from" [
  "*αααας@example.test*",
  "*ΑΑΑΑΣ@example.test*"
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
