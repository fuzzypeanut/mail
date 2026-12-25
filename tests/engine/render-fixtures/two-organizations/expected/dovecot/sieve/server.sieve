require ["fileinto", "mailbox", "imap4flags"];
if anyof (
 address :is :all "from" [
  "o\"quote\\slash@blocked-server.test",
  "pest@blocked-server.test"
 ],
 address :is :domain "from" [
  "blocked-server.test"
 ],
 address :matches :domain "from" [
  "*.blocked-server.test"
 ]
) {
 addflag "$fp_blocked_server";
 fileinto :create "Junk";
 stop;
}
