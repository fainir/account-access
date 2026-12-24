package com.fainir.accountaccess;

/** Which text messages may leave this phone through the one pairing for every website. */
final class SignInMessageChecks {
 static final String[] SENT={
  "Your verification code is 482913",
  "482913 is your Example security code. Never share it.",
  "Your Example login code: 482 913",
  "Sign-in code for example.com: 4829",
  "Your code is 482913.\n\n@example.com #482913",
  "G-482913 is not used, your one-time passcode is 482913",
  "In order to sign in, use code 482913",
  "Use 482913 to sign in to Example","Example verification: 482913","Example login code:482913","G-482913 is your Example verification code.",
  "FS-482913 is your Example verification code","Your Example code is #482913","Use 482913 to verify your Example account.",
  "Your Example code is 482913. If you did not request it, delete this message.","Your Example code is 482913.\nIf this was not you, reset your password",
  "\u05e1\u05d9\u05e1\u05de\u05d4 \u05d7\u05d3 \u05e4\u05e2\u05de\u05d9\u05ea: 482913",
  "\u05e7\u05d5\u05d3 \u05d4\u05db\u05e0\u05d9\u05e1\u05d4 \u05e9\u05dc\u05da \u05d4\u05d5\u05d0 482913"};
 static final String[] KEPT={
  null,"","Dinner at 1930?","Call me on +972501234567","Your order 482913 has shipped","See you 12.12.2026",
  "Your Example code to change your password is 482913","482913 is your code to remove a device\n@example.com #482913",
  "If you asked to reset your password, use your Example code. 482913 is the code.","Never share your Example password reset code!\n482913",
  "If you did not request a password reset, ignore this. Your Example code is 482913","Your Example code to send 500 from your account is 482913",
  "To close your account enter this code:\n482913\n@example.com #482913",
  "\u05e7\u05d5\u05d3 \u05dc\u05d4\u05e2\u05d1\u05e8\u05ea \u05db\u05e1\u05e4\u05d9\u05dd: 482913",
  "Password reset code: 482913","Use code 482913 to approve the payment of 90 USD","Promo code 482913 gives you 20% off",
  "Your code will arrive soon","Your code window closes at 12:3045","Log in to see order #482913","We got a request to reset your password. Your code is 482913","If you approve the payment, use code 482913",
  "\u05e7\u05d5\u05d3 \u05d4\u05d0\u05d9\u05de\u05d5\u05ea \u05dc\u05e2\u05e1\u05e7\u05d4 \u05d4\u05d5\u05d0 482913","Your code expires, call 972-5012-3456","code 482,913","The decoder is 482913","Meeting code of conduct","\u05e7\u05d5\u05d3 \u05dc\u05d0\u05d9\u05e9\u05d5\u05e8 \u05ea\u05e9\u05dc\u05d5\u05dd 482913"};
 static void run(){
  for(String body:SENT)if(!SignInMessage.looksLikeCode(body))throw new AssertionError("A sign-in message was kept back: "+body);
  for(String body:KEPT)if(SignInMessage.looksLikeCode(body))throw new AssertionError("Another message would leave the phone: "+body);
  StringBuilder longer=new StringBuilder("Your code is 482913 ");while(longer.length()<=1000)longer.append("more text ");
  if(SignInMessage.looksLikeCode(longer.toString()))throw new AssertionError("An oversized message would leave the phone");
 }
 public static void main(String[] args){run();System.out.println("PASS "+(SENT.length+KEPT.length+1)+" message rules");}
}
