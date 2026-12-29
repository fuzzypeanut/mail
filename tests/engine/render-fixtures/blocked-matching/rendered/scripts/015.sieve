require ["fileinto", "mailbox", "imap4flags"];
if anyof (
 address :is :all "from" [
  "οδος@example.test",
  "Οδος@example.test",
  "οΔος@example.test",
  "ΟΔος@example.test",
  "οδΟς@example.test",
  "ΟδΟς@example.test",
  "οΔΟς@example.test",
  "ΟΔΟς@example.test",
  "οδοΣ@example.test",
  "ΟδοΣ@example.test",
  "οΔοΣ@example.test",
  "ΟΔοΣ@example.test",
  "οδΟΣ@example.test",
  "ΟδΟΣ@example.test",
  "οΔΟΣ@example.test",
  "ΟΔΟΣ@example.test"
 ],
 allof (exists "from", not address :matches :domain "from" "*", header :matches "from" [
  "*οδος@example.test*",
  "*Οδος@example.test*",
  "*οΔος@example.test*",
  "*ΟΔος@example.test*",
  "*οδΟς@example.test*",
  "*ΟδΟς@example.test*",
  "*οΔΟς@example.test*",
  "*ΟΔΟς@example.test*",
  "*οδοΣ@example.test*",
  "*ΟδοΣ@example.test*",
  "*οΔοΣ@example.test*",
  "*ΟΔοΣ@example.test*",
  "*οδΟΣ@example.test*",
  "*ΟδΟΣ@example.test*",
  "*οΔΟΣ@example.test*",
  "*ΟΔΟΣ@example.test*"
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
