require ["fileinto", "mailbox", "imap4flags"];
if anyof (
 address :is :all "from" [
  "pest@personal.test"
 ],
 address :is :domain "from" [
  "spam.personal.test"
 ],
 address :matches :domain "from" [
  "*.spam.personal.test"
 ],
 allof (exists "from", not address :matches :domain "from" "*"),
 address :contains :domain "from" ["。", "．", "｡"]
) {
 addflag "$fp_blocked_personal";
 fileinto :create "Junk";
 stop;
}
if header :is "X-Spam" "Yes" {
 addflag "$fp_spam";
 fileinto :create "Junk";
 stop;
}
