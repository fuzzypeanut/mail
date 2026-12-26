require ["fileinto", "mailbox", "imap4flags"];
if anyof (
 address :is :all "from" [
  "åsa.öst@example.test",
  "Åsa.öst@example.test",
  "Åsa.öst@example.test",
  "åsa.Öst@example.test",
  "Åsa.Öst@example.test",
  "Åsa.Öst@example.test"
 ],
 allof (exists "from", not address :matches :domain "from" "*", header :matches "from" [
  "*åsa.öst@example.test*",
  "*Åsa.öst@example.test*",
  "*Åsa.öst@example.test*",
  "*åsa.Öst@example.test*",
  "*Åsa.Öst@example.test*",
  "*Åsa.Öst@example.test*"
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
