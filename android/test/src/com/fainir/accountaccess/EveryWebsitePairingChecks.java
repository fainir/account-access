package com.fainir.accountaccess;

import org.json.JSONObject;

/** The pairing that serves every website, and the refusal of anything between it and the older exact one. */
final class EveryWebsitePairingChecks {
 static JSONObject pair() throws Exception {
  return new JSONObject().put("version",2).put("source","website-phone").put("url","https://192.168.1.9:4443/v1/login-code/website-phone")
   .put("token","fictional-token-fictional-token-fictional-00").put("certificate_sha256",new String(new char[64]).replace('\0','a')).put("recipient","paired-android-phone");
 }
 static void refused(JSONObject value,String reason){
  try{Pairing.validate(value);}catch(Exception expected){return;}
  throw new AssertionError(reason);
 }
 static void run() throws Exception {
  Pairing.validate(pair());
  if(!Pairing.every(pair()))throw new AssertionError("The pairing for every website was not recognized");
  refused(pair().put("version",1),"An exact pairing without a message was accepted");
  refused(pair().put("version",3),"An unknown pairing version was accepted");
  refused(pair().put("sender","Example"),"A mixed pairing was accepted");
  refused(pair().put("template","{code}"),"A mixed pairing was accepted");
  refused(pair().put("recipient","other"),"An unknown recipient was accepted");
  refused(pair().put("source","another-source").put("url","https://192.168.1.9:4443/v1/login-code/another-source"),"An exact source was accepted for every website");
  refused(pair().put("url","https://8.8.8.8/v1/login-code/website-phone"),"A public address was accepted");
  // Android's computer permission must work for this pairing too, and change with every new one.
  String bound=ComputerAssociation.binding(pair().put("bluetooth_service_uuid","e252e1a8-74ae-4fe5-8a8d-946742f51b4f"));
  if(!bound.matches("[0-9a-f]{64}"))throw new AssertionError("The computer permission has no binding");
  if(bound.equals(ComputerAssociation.binding(pair().put("bluetooth_service_uuid","e252e1a8-74ae-4fe5-8a8d-946742f51b4f").put("token","another-token-another-token-another-token-0"))))throw new AssertionError("A new pairing kept the earlier permission");
  JSONObject typed=PhoneCodeDelivery.manualPayload(pair(),"4829",1_800_000_000_000L,"typed-1");
  if(!"typed-by-owner".equals(typed.getString("sender"))||!"4829".equals(typed.getString("body"))||typed.length()!=5)throw new AssertionError("A typed code changed");
  for(String code:new String[]{null,"","123","123456789","12a4","1234 "}){
   if(PhoneCodeDelivery.validCode(pair(),code))throw new AssertionError("A malformed typed code was accepted");
  }
 }
}
