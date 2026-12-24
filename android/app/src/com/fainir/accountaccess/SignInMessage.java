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
 // Advice such as "If this was not you, reset your password" does not change what the code is for.
 private static final Pattern ADVICE=Pattern.compile("(?:^|(?<=[.!?;\n]))[\\s(]*(?:if|did not|didn['\u2019]?t|not you|do not|don['\u2019]?t|never|we will never|we['\u2019]ll never|\u05d0\u05dd|\u05d0\u05d9\u05df|\u05dc\u05d0 \u05d1\u05d9\u05e7\u05e9\u05ea)"
   +"(?![A-Za-z0-9_'\u2019\u05d0-\u05ea])[^.!?;\n0-9]*(?=[.!?;\n]|$)",FLAGS);
 private static final Pattern NUMBER=Pattern.compile("(?<![A-Za-z0-9_.,/$\u20ac\u00a3\u20aa+@-])(?<![0-9]:)(?<![0-9][ -])(?:[0-9]{3}[ -][0-9]{3}(?![ -][0-9])|[0-9]{4,8})(?![A-Za-z0-9_@/%$\u20ac\u00a3\u20aa]|[-.,:][0-9])");
 private static final Pattern PREFIX=Pattern.compile("\\b[A-Z]{1,3}-(?=[0-9]{4,8}\\b)");

 static boolean looksLikeCode(String body){
  if(body==null||body.isEmpty()||body.length()>1000||!WORDS.matcher(body).find()||OTHER.matcher(ADVICE.matcher(body).replaceAll(" ")).find())return false;
  Matcher number=NUMBER.matcher(PREFIX.matcher(body).replaceAll(""));
  return number.find();
 }
 private SignInMessage(){}
}
