require ["fileinto", "mailbox", "imap4flags"];
if anyof (
 allof (
  address :matches :all "from" ["??????????????@example.test"],
  address :matches :localpart "from" ["å????????????", "Å????????????"],
  address :matches :localpart "from" ["??ä??????????", "??Ä??????????"],
  address :matches :localpart "from" ["????ö????????", "????Ö????????"],
  address :matches :localpart "from" ["??????ü??????", "??????Ü??????"],
  address :matches :localpart "from" ["????????é????", "????????É????"],
  address :matches :localpart "from" ["??????????ø??", "??????????Ø??"],
  address :matches :localpart "from" ["????????????æ", "????????????Æ"]
 ),
 allof (exists "from", anyof (
  not address :matches :domain "from" "*",
  address :contains :domain "from" [" ", "!", "\"", "#", "$", "%", "&", "'", "(", ")", "*", "+", ",", "/", ":", ";", "<", "=", ">", "?", "@", "[", "]", "^", "`", "{", "|", "}", "~", "‌", "‍"],
  address :matches :domain "from" ["*_", "*-"],
  header :matches "from" ["*,*", "*;*", "*<*<*", "*>*@*"],
  allof (header :matches "from" ["*@*@*"], not header :matches "from" ["*<*"])
 ), header :matches "from" [
  "*åäöüéøæ@example.test*",
  "*ÅÄÖÜÉØÆ@example.test*"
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
