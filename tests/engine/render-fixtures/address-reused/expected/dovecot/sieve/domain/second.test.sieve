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
  address :contains :domain "from" [" ", "!", "\"", "#", "$", "%", "&", "'", "(", ")", "*", "+", ",", "/", ":", ";", "<", "=", ">", "?", "@", "[", "]", "^", "`", "{", "|", "}", "~", "‌", "‍"],
  address :matches :domain "from" ["*_", "*-"],
  header :matches "from" ["*,*", "*;*", "*<*<*", "*>*@*"],
  allof (header :matches "from" ["*@*@*"], not header :matches "from" ["*<*"])
 ), header :matches "from" [
  "*@*all-levels.test*",
  "*@*blocked-second.test*"
 ]),
 address :contains :domain "from" ["。", "．", "｡", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", "　", "­", "͏", "᠋", "᠌", "᠍", "᠎", "᠏", "​", "‎", "‏", "‪", "‫", "‬", "‭", "‮", "⁠", "⁡", "⁢", "⁣", "⁤", "⁥", "⁦", "⁧", "⁨", "⁩", "⁪", "⁫", "⁬", "⁭", "⁮", "⁯", "﻿", "︀", "︁", "︂", "︃", "︄", "︅", "︆", "︇", "︈", "︉", "︊", "︋", "︌", "︍", "︎", "️", "a‌", "b‌", "c‌", "d‌", "e‌", "f‌", "g‌", "h‌", "i‌", "j‌", "k‌", "l‌", "m‌", "n‌", "o‌", "p‌", "q‌", "r‌", "s‌", "t‌", "u‌", "v‌", "w‌", "x‌", "y‌", "z‌", "0‌", "1‌", "2‌", "3‌", "4‌", "5‌", "6‌", "7‌", "8‌", "9‌", ".‌", "-‌", "a‍", "b‍", "c‍", "d‍", "e‍", "f‍", "g‍", "h‍", "i‍", "j‍", "k‍", "l‍", "m‍", "n‍", "o‍", "p‍", "q‍", "r‍", "s‍", "t‍", "u‍", "v‍", "w‍", "x‍", "y‍", "z‍", "0‍", "1‍", "2‍", "3‍", "4‍", "5‍", "6‍", "7‍", "8‍", "9‍", ".‍", "-‍"],
 address :matches :domain "from" ["‌*", "‍*"],
 header :matches "from" ["*<*@*\\\\*"],
 allof (header :matches "from" ["*@*\\\\*"], not header :matches "from" ["*<*"])
) {
 addflag "$fp_blocked_organization";
}
