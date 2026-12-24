package com.fainir.accountaccess;

import android.app.Activity;
import android.app.NotificationManager;
import android.content.ComponentName;
import android.content.Intent;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.os.Bundle;
import android.service.notification.NotificationListenerService;
import android.provider.Settings;
import android.provider.Telephony;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import org.json.JSONObject;
import android.text.InputFilter;
import android.text.method.PasswordTransformationMethod;
import android.text.InputType;
import android.view.View;
import android.view.ViewGroup;
import android.view.accessibility.AccessibilityNodeInfo;

public final class MainActivity extends Activity {
 private static final int INK=0xff172e40, MUTED=0xff40576a, ACCENT=0xff00665c;
 private TextView status,detail,feedback,manualStatus,source;
 private LinearLayout pairing,association,permission,manual,manage;
 private EditText paste,manualCode;
 private Button review,sendCode,disconnect;
 private final Runnable listenerChange=this::refreshConnection;
 private boolean rebindRequested,answering;
 private String mac;  // What the paired Mac answered since this screen opened.

 @Override public void onCreate(Bundle saved){
  super.onCreate(saved);
  if(Build.VERSION.SDK_INT>=35)getWindow().getDecorView().setOnApplyWindowInsetsListener((v,insets)->{
   android.graphics.Insets safe=insets.getInsets(android.view.WindowInsets.Type.systemBars()
     |android.view.WindowInsets.Type.displayCutout()|android.view.WindowInsets.Type.ime());
   v.setPadding(safe.left,safe.top,safe.right,safe.bottom);
   return android.view.WindowInsets.CONSUMED;
  });
  ScrollView scroll=new ScrollView(this);
  scroll.setBackgroundColor(0xfff2f6f8);
  LinearLayout page=new LinearLayout(this);
  page.setOrientation(LinearLayout.VERTICAL);
  page.setPadding(dp(20),dp(24),dp(20),dp(24));
  scroll.addView(page);
  setContentView(scroll);
  text(page,"Account Access Phone",23,true,0);
  LinearLayout card=section(page,20);
  card.setBackground(background(0xffffffff));
  card.setPadding(dp(16),dp(16),dp(16),dp(16));
  status=text(card,"",20,true,0);
  status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
  detail=text(card,"",16,false,6);

  pairing=section(card,0);
  add(pairing,"Scan the pairing QR",true,()->startActivityForResult(new Intent(this,ScanActivity.class),10));
  TextView label=text(pairing,"Or paste the pairing text from your Mac",15,false,16);
  paste=new EditText(this);
  paste.setHint("Pairing text");
  paste.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_PASSWORD);
  field(pairing,paste,label);
  add(pairing,"Use pasted pairing",false,()->{
   try{savePairing(paste.getText().toString());}
   catch(Exception e){message("Pairing failed. Use the QR or pairing text from Account Access on your Mac.");}
  });
  association=section(card,0);
  text(association,"Keep the pairing screen open on your Mac. Turn on Bluetooth on both devices and confirm the matching computer in Android.",15,false,10);
  text(association,"This lets the app deliver matching login messages in the background. Disconnecting removes this permission.",14,false,8);
  add(association,"Connect computer with Android",true,()->ComputerAssociation.request(this,message->{
   if(!isDestroyed()){refreshConnection();if(association.isShown())message(message);}
  }));
  permission=section(card,0);
  text(permission,"Android grants access to all notifications. Account Access sends only fresh text messages that look like a sign-in code, straight to your paired Mac. It ignores the rest on this phone.",15,false,10);
  add(permission,"Allow login notification access",true,this::openNotificationSettings);
  feedback=text(card,"",15,false,10);
  feedback.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
  feedback.setVisibility(View.GONE);

  String defaultPackage=Telephony.Sms.getDefaultSmsPackage(this);
  if(!getSharedPreferences("settings",0).contains("sms_package"))getSharedPreferences("settings",0).edit().putString("sms_package",defaultPackage==null?"com.google.android.apps.messaging":defaultPackage).apply();
  manage=section(page,12);
  source=text(manage,"",15,false,0);
  review=add(manage,"Review notification access",false,this::openNotificationSettings);

  manual=section(page,20);
  TextView codeLabel=text(manual,"Enter a login code manually",17,true,0);
  text(manual,"If Android hides a code, use only the message for the sign-in that waits on your Mac. Never use a code for payments or account changes.",15,false,6);
  text(manual,"Sending confirms the message matches your login. The code goes straight to your paired Mac. It is never saved or shown in AI chat.",14,false,6);
  manualCode=new EditText(this);
  manualCode.setHint("Login code");
  manualCode.setContentDescription("Account Access login code input");
  manualCode.setInputType(InputType.TYPE_CLASS_NUMBER|InputType.TYPE_NUMBER_VARIATION_PASSWORD);
  manualCode.setTransformationMethod(PasswordTransformationMethod.getInstance());
  manualCode.setAccessibilityDelegate(new View.AccessibilityDelegate(){
   @Override public void onInitializeAccessibilityNodeInfo(View host,AccessibilityNodeInfo info){
    super.onInitializeAccessibilityNodeInfo(host,info);info.setPassword(true);
   }
  });
  manualCode.setFilters(new InputFilter[]{new InputFilter.LengthFilter(8)});
  field(manual,manualCode,codeLabel);
  sendCode=add(manual,"Send code to paired computer",false,this::sendManualCode);
  sendCode.setContentDescription("Send login code to paired computer");
  manualCode.setOnEditorActionListener((v,action,event)->{
   if(action!=android.view.inputmethod.EditorInfo.IME_ACTION_DONE)return false;
   if(sendCode.isEnabled())sendCode.performClick();
   return true;
  });
  manualStatus=text(manual,"",15,false,4);
  manualStatus.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
  disconnect=add(page,"Disconnect phone",false,()->{
   try{
    Pairing.clear(this);
    resetInputs();refreshStatus();message("Phone disconnected.");scroll.scrollTo(0,0);
   }catch(Exception e){
    getSharedPreferences("settings",0).edit().putBoolean("disconnect_pending",true).apply();
    refreshStatus();message("Check Android’s connected device permissions and try disconnecting again.");
   }
  });
  add(page,"Open source licenses",false,this::showLicenses);
  refreshStatus();
 }
 private void sendManualCode(){
  String code=manualCode.getText().toString();
  manualCode.setText("");
  sendCode.setEnabled(false);
  manualStatus.setText("Sending to your paired Mac…");
  PhoneCodeDelivery.submitManualCode(getApplicationContext(),code,result->runOnUiThread(()->{
   if(!isDestroyed()){sendCode.setEnabled(true);manualStatus.setText(manualMessage(result));}
  }));
 }
 String manualMessage(String result){
  switch(result){
   case "delivered":return "Code delivered to the paired computer.";
   case "manual_code_invalid":return "Enter only the digits of the code from the current login message.";
   case "http_403":return "Your Mac did not use this code. It needs exactly one waiting sign-in. Ask your AI to sign in again, then use the new code.";
   case "http_401":return "Your Mac no longer accepts this pairing. Scan a new pairing QR from Account Access on your Mac.";
   case "computer_permission_required":return "Connect this phone to the paired computer before sending a code.";
   case "pairing_unavailable":return "Phone pairing is unavailable. Pair again from Account Access on the computer.";
   case "delivery_expired":return "The code expired before delivery. Request a fresh code and try again.";
   case "delivery_pairing_changed":return "The paired connection changed. Pair the phone again before sending a code.";
   case "manual_code_recently_delivered":return "A login code was just delivered. Wait for the paired computer to finish before sending another.";
   case "delivery_queue_unavailable":return "A code transfer is already in progress. Wait for it to finish, then try again.";
   default:return "The code was not delivered. Check the paired computer and private Wi-Fi, then request a fresh code.";
  }
 }
 void showLicenses(){
  try(java.io.InputStream input=getAssets().open("THIRD_PARTY_NOTICES.txt");java.io.ByteArrayOutputStream text=new java.io.ByteArrayOutputStream()){
   byte[] block=new byte[4096];int size;while((size=input.read(block))!=-1){if(text.size()+size>65536)throw new java.io.IOException();text.write(block,0,size);}
   new android.app.AlertDialog.Builder(this).setTitle("Open source licenses").setMessage(new String(text.toByteArray(),"UTF-8")).setPositiveButton("Close",null).show();
  }catch(java.io.IOException unavailable){new android.app.AlertDialog.Builder(this).setTitle("Open source licenses").setMessage("The license notice could not be opened. Reinstall the verified app package to restore it.").setPositiveButton("Close",null).show();}
 }
 private int dp(int value){return Math.round(value*getResources().getDisplayMetrics().density);}
 private GradientDrawable background(int color){
  GradientDrawable drawable=new GradientDrawable();
  drawable.setColor(color);drawable.setCornerRadius(dp(12));
  return drawable;
 }
 private void place(LinearLayout parent,View child,int top){
  LinearLayout.LayoutParams layout=new LinearLayout.LayoutParams(
    ViewGroup.LayoutParams.MATCH_PARENT,ViewGroup.LayoutParams.WRAP_CONTENT);
  layout.topMargin=dp(top);parent.addView(child,layout);
 }
 private LinearLayout section(LinearLayout parent,int top){
  LinearLayout group=new LinearLayout(this);
  group.setOrientation(LinearLayout.VERTICAL);place(parent,group,top);return group;
 }
 private TextView text(LinearLayout parent,String value,int size,boolean heading,int top){
  TextView label=new TextView(this);
  label.setText(value);label.setTextSize(size);label.setTextColor(heading?INK:MUTED);
  label.setLineSpacing(dp(2),1);
  if(heading){
   label.setTypeface(Typeface.DEFAULT_BOLD);
   if(Build.VERSION.SDK_INT>=28)label.setAccessibilityHeading(true);
  }
  place(parent,label,top);return label;
 }
 private void field(LinearLayout parent,EditText field,TextView label){
  field.setId(View.generateViewId());label.setLabelFor(field.getId());
  field.setSaveEnabled(false);field.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
  field.setImeOptions(android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
     |android.view.inputmethod.EditorInfo.IME_ACTION_DONE);
  field.setMinHeight(dp(48));field.setSingleLine(true);
  field.setTextColor(INK);field.setHintTextColor(MUTED);place(parent,field,4);
 }
 private Button add(LinearLayout parent,String title,boolean primary,Runnable action){
  Button button=new Button(this);
  button.setText(title);button.setAllCaps(false);button.setTextSize(16);
  button.setMinHeight(dp(48));button.setPadding(dp(8),dp(10),dp(8),dp(10));
  button.setTextColor(primary?0xffffffff:ACCENT);
  button.setBackgroundTintList(android.content.res.ColorStateList.valueOf(primary?ACCENT:0xffe0f0ed));
  button.setOnClickListener(v->action.run());place(parent,button,10);
  return button;
 }
 private void message(String value){
  feedback.setText(value);feedback.setVisibility(value.isEmpty()?View.GONE:View.VISIBLE);
 }
 private void resetInputs(){
  getSharedPreferences("settings",0).edit().remove("disconnect_pending").apply();
  mac=null;
  paste.setText("");manualCode.setText("");manualStatus.setText("");message("");
  rebindRequested=false;
 }
 private void savePairing(String raw)throws Exception{
  Pairing.save(this,raw);resetInputs();refreshConnection();
 }
 private boolean hasNotificationAccess(){
  if(Build.VERSION.SDK_INT<27)return LoginNotifications.connected();
  NotificationManager manager=getSystemService(NotificationManager.class);
  return manager!=null&&manager.isNotificationListenerAccessGranted(new ComponentName(this,LoginNotifications.class));
 }
 private void openNotificationSettings(){
  try{
   if(Pairing.load(this)==null||!ComputerAssociation.ready(this)){refreshStatus();return;}
   startActivity(new Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS));
  }catch(Exception unavailable){message("Open Notification access in Android Settings and select Account Access login codes.");}
 }
 private void refreshStatus(){
  JSONObject pair=null;
  boolean unreadable=false;
  try{pair=Pairing.load(this);}catch(Exception e){unreadable=true;}
  boolean paired=pair!=null;
  boolean associated=paired&&ComputerAssociation.ready(this);
  boolean allowed=associated&&hasNotificationAccess();
  boolean connected=allowed&&LoginNotifications.connected();
  if(associated&&association.getVisibility()==View.VISIBLE)message("");
  pairing.setVisibility(!paired?View.VISIBLE:View.GONE);
  association.setVisibility(paired&&!associated?View.VISIBLE:View.GONE);
  permission.setVisibility(associated&&!allowed?View.VISIBLE:View.GONE);
  manage.setVisibility(paired?View.VISIBLE:View.GONE);
  manual.setVisibility(paired?View.VISIBLE:View.GONE);
  boolean pending=getSharedPreferences("settings",0).getBoolean("disconnect_pending",false);
  disconnect.setVisibility(paired||unreadable||pending?View.VISIBLE:View.GONE);
  disconnect.setText(pending?"Retry disconnect":"Disconnect phone");
  review.setVisibility(allowed?View.VISIBLE:View.GONE);
  if(!paired){
   status.setText(unreadable?"Repair phone pairing":"Pair this phone");
   detail.setText("On your Mac, open Account Access and choose Pair Android phone. Keep both devices on the same private Wi-Fi.");
   source.setText("");
  }else{
   source.setText((Pairing.every(pair)?"Sign-in codes for all your websites":"Approved sender  "+pair.optString("sender"))+"\nSMS app  "+getSharedPreferences("settings",0).getString("sms_package",""));
   if(!associated){
    status.setText("Connect your Mac");
    detail.setText("Pairing saved. Android needs your approval before messages can be shared.");
   }else if(!allowed){
    status.setText("Allow notifications");
    detail.setText("Pairing saved. Select Account Access login codes in Android Settings.");
   }else if(!connected){
    status.setText("Reconnecting to Android");
    detail.setText("Pairing saved. Wait for notification access to connect before starting a sign-in.");
   }else{
    status.setText("Notifications connected");
    if(!Pairing.every(pair))detail.setText("Keep both devices on the same private Wi-Fi. Use the message test on your Mac to confirm delivery.");
    else if(mac==null){
     status.setText("Checking your Mac");
     detail.setText("Keep both devices on the same private Wi-Fi.");
     answer(pair);
    }else if("delivered".equals(mac)){
     status.setText("Connected to your Mac");
     detail.setText("Setup is complete for all your websites. Keep both devices on the same private Wi-Fi.");
    }else if("http_401".equals(mac)){
     status.setText("Pair this phone again");
     detail.setText("Your Mac no longer accepts this pairing. Choose Disconnect phone, then scan a new QR from Account Access on your Mac.");
    }else{
     status.setText("Your Mac did not answer");
     detail.setText("Check that both devices use the same private Wi-Fi, then open this app again. If you made a newer pairing code on your Mac, scan that one.");
    }
   }
  }
 }
 private void answer(JSONObject pair){
  if(answering)return;
  answering=true;
  PhoneCodeDelivery.submitReady(getApplicationContext(),pair,result->runOnUiThread(()->{
   answering=false;
   if(isDestroyed())return;
   mac=result;
   refreshStatus();
  }));
 }
 @Override protected void onStart(){super.onStart();LoginNotifications.observe(listenerChange);}
 @Override protected void onStop(){LoginNotifications.removeObserver(listenerChange);super.onStop();}
 @Override protected void onResume(){super.onResume();mac=null;refreshConnection();}
 private void refreshConnection(){
  refreshStatus();
  if(LoginNotifications.connected())rebindRequested=false;
  if(!rebindRequested&&review.getVisibility()==View.VISIBLE&&!LoginNotifications.connected()){
   rebindRequested=true;
   try{NotificationListenerService.requestRebind(new ComponentName(this,LoginNotifications.class));}
   catch(RuntimeException unavailable){message("Check notification access in Android Settings.");}
  }
 }
 @Override protected void onActivityResult(int request,int result,Intent data){
  super.onActivityResult(request,result,data);
  if(request==10&&result==RESULT_OK&&data!=null){
   try{savePairing(data.getStringExtra("pairing"));}
   catch(Exception e){message("This QR is not a valid Account Access pairing.");}
  }
 }
}
