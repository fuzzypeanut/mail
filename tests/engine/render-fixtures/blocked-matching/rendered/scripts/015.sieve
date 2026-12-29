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
 allof (exists "from", anyof (
  not address :matches :domain "from" "*",
  address :contains :domain "from" [" ", "!", "\"", "#", "$", "%", "&", "'", "(", ")", "*", "+", ",", "/", ":", ";", "<", "=", ">", "?", "@", "[", "]", "^", "`", "{", "|", "}", "~", "‌", "‍"],
  address :matches :domain "from" ["*_", "*-"],
  header :matches "from" ["*,*", "*;*", "*<*<*", "*>*@*"],
  allof (header :matches "from" ["*@*@*"], not header :matches "from" ["*<*"])
 ), header :matches "from" [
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
 address :contains :domain "from" ["。", "．", "｡", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", "　", "­", "͏", "᠋", "᠌", "᠍", "᠎", "᠏", "​", "‎", "‏", "‪", "‫", "‬", "‭", "‮", "⁠", "⁡", "⁢", "⁣", "⁤", "⁥", "⁦", "⁧", "⁨", "⁩", "⁪", "⁫", "⁬", "⁭", "⁮", "⁯", "﻿", "︀", "︁", "︂", "︃", "︄", "︅", "︆", "︇", "︈", "︉", "︊", "︋", "︌", "︍", "︎", "️", "a‌", "b‌", "c‌", "d‌", "e‌", "f‌", "g‌", "h‌", "i‌", "j‌", "k‌", "l‌", "m‌", "n‌", "o‌", "p‌", "q‌", "r‌", "s‌", "t‌", "u‌", "v‌", "w‌", "x‌", "y‌", "z‌", "0‌", "1‌", "2‌", "3‌", "4‌", "5‌", "6‌", "7‌", "8‌", "9‌", ".‌", "-‌", "a‍", "b‍", "c‍", "d‍", "e‍", "f‍", "g‍", "h‍", "i‍", "j‍", "k‍", "l‍", "m‍", "n‍", "o‍", "p‍", "q‍", "r‍", "s‍", "t‍", "u‍", "v‍", "w‍", "x‍", "y‍", "z‍", "0‍", "1‍", "2‍", "3‍", "4‍", "5‍", "6‍", "7‍", "8‍", "9‍", ".‍", "-‍"],
 address :matches :domain "from" ["‌*", "‍*"],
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
