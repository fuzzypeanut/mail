require ["fileinto", "mailbox", "imap4flags"];
if anyof (
 address :is :all "from" [
  "o\"quote\\slash@blocked-server.test",
  "pest@blocked-server.test"
 ],
 address :is :domain "from" [
  "all-levels.test",
  "blocked-server.test"
 ],
 address :matches :domain "from" [
  "*.all-levels.test",
  "*.blocked-server.test"
 ],
 allof (exists "from", not address :matches :domain "from" "*"),
 address :contains :domain "from" ["。", "．", "｡"]
) {
 addflag "$fp_blocked_server";
}
