package com.fainir.accountaccess;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Decides on this phone whether a text message looks like one sign-in code.
 * Everything else stays here. The paired computer then checks which website it
 * names, and drops it unless that website's sign-in is waiting.
 */
final class SignInMessage {
 private static final int FLAGS=Pattern.CASE_INSENSITIVE|Pattern.UNICODE_CASE;
 private static final Pattern WORDS=Pattern.compile("\\b(?:sign[- ]?in|log[- ]?in|code|passcode|otp|one[- ]time|pin|verif(?:y|ication))\\b|\u05e7\u05d5\u05d3|\u05db\u05e0\u05d9\u05e1\u05d4|\u05d7\u05d3[- ]\u05e4\u05e2\u05de\u05d9",FLAGS);
 private static final Pattern OTHER=Pattern.compile("reset|recover|transfer|payment|purchase|receipt|invoice|withdraw|transaction|delete|promo|discount|coupon|gift|sign[- ]?up|registration|\\border\\s*#|"
   +"[$\u20ac\u00a3\u20aa]|\\b(?:usd|eur|gbp|ils|nis|amount)\\b|\u05ea\u05e9\u05dc\u05d5\u05dd|\u05d4\u05e2\u05d1\u05e8\u05d4|\u05d0\u05d9\u05e4\u05d5\u05e1|\u05e9\u05d7\u05d6\u05d5\u05e8|\u05d4\u05e8\u05e9\u05de\u05d4|"
   +"\u05e1\u05db\u05d5\u05dd|\u05e9\"\u05d7|\u05e2\u05e1\u05e7\u05d4|\u05e8\u05db\u05d9\u05e9\u05d4|\u05d7\u05d9\u05d5\u05d1|\u05d0\u05e9\u05e8\u05d0\u05d9",FLAGS);
 // So is a change to an account.
 private static final Pattern CHANGE=Pattern.compile("\\b(?:chang(?:e|es|ed|ing)|updat(?:e|es|ed|ing)|remov(?:e|es|ed|ing|al)|disabl(?:e|es|ed|ing)|deactivat[a-z]*|unlink[a-z]*|allow(?:s|ed|ing)?|turn(?:ed|ing)? o(?:n|ff)|"
   +"new (?:device|phone|mobile|number|e-?mail|password|computer)|clos(?:e|ing)|eras(?:e|ing)|send(?:ing)?(?! (?:stop|help|this|it)\\b)|stop(?! to (?:cancel|end|"
   +"opt)\\b)(?=[ -]))\\b|\u05e9\u05d9\u05e0\u05d5\u05d9|\u05dc\u05e9\u05e0\u05d5\u05ea|\u05e2\u05d3\u05db\u05d5\u05df|\u05dc\u05e2\u05d3\u05db\u05df|"
   +"\u05d4\u05e1\u05e8[\u05d4\u05ea]|\u05dc\u05d4\u05e1\u05d9\u05e8|\u05d1\u05d9\u05d8\u05d5\u05dc|\u05dc\u05d1\u05d8\u05dc|\u05de\u05db\u05e9\u05d9\u05e8|"
   +"\u05d4\u05d7\u05dc\u05e4[\u05d4\u05ea]|\u05dc\u05d4\u05d7\u05dc\u05d9\u05e3|\u05e1\u05d2\u05d9\u05e8[\u05d4\u05ea]|\u05dc\u05e1\u05d2\u05d5\u05e8|"
   +"\u05de\u05d7\u05d9\u05e7[\u05d4\u05ea]|\u05dc\u05de\u05d7\u05d5\u05e7|\u05d4\u05e2\u05d1\u05e8\u05ea|\u05e8\u05db\u05d9\u05e9\u05ea|\u05dc\u05e8\u05db\u05d5\u05e9|"
   +"\u05e2\u05e1\u05e7\u05ea|\u05d4\u05e8\u05e9\u05de\u05ea|\u05dc\u05d4\u05d9\u05e8\u05e9\u05dd",FLAGS);
 // Advice such as "If this was not you, reset your password" does not change what the code is for.
 private static final Pattern ADVICE=Pattern.compile("(?:^|(?<=[.!?;\\n]))[\\s(]*(?:if|\u05d0\u05dd)(?![A-Za-z0-9_'\u2019\u05d0-\u05ea])(?=[^,.!?;\\n0-9]*(?:\\bnot|n['\u2019]?t|"
   +"\u05dc\u05d0)(?![A-Za-z0-9_'\u2019\u05d0-\u05ea]))(?![^,.!?;\\n]*(?:reset|recover|transfer|pay|purchas|delet|chang|updat|remov|disabl|cancel|clos|eras|"
   +"\u05d0\u05d9\u05e4\u05d5\u05e1|\u05e9\u05d9\u05e0\u05d5\u05d9|\u05dc\u05d0\u05e4\u05e1|\u05dc\u05e9\u05e0\u05d5\u05ea|\u05dc\u05d1\u05d8\u05dc|"
   +"\u05dc\u05e1\u05d2\u05d5\u05e8))[^,.!?;\\n0-9]*(?:,(?![^.!?;\\n]*(?:\\b(?:code|enter|use)\\b|cancel|clos|eras))[^.!?;\\n0-9]*)?(?=[.!?;\\n]|$)",FLAGS);
 private static final Pattern NUMBER=Pattern.compile("(?<![A-Za-z0-9_.,/$\u20ac\u00a3\u20aa+@-])(?<![0-9]:)(?<![0-9][ -])(?:[0-9]{3}[ -][0-9]{3}(?![ -][0-9])|[0-9]{4,8})(?![A-Za-z0-9_@/%$\u20ac\u00a3\u20aa]|[-.,:][0-9])");
 private static final Pattern PREFIX=Pattern.compile("\\b[A-Z]{1,3}-(?=[0-9]{4,8}\\b)");

 static boolean looksLikeCode(String body){
  if(body==null||body.isEmpty()||body.length()>1000||!WORDS.matcher(body).find())return false;
  String rest=ADVICE.matcher(body).replaceAll(" ");
  if(OTHER.matcher(rest).find()||CHANGE.matcher(rest).find())return false;
  Matcher number=NUMBER.matcher(PREFIX.matcher(body).replaceAll(""));
  return number.find();
 }
 private SignInMessage(){}
}
