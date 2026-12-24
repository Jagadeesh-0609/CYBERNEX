import test from "node:test";
import assert from "node:assert/strict";
import { badgeState, notificationList } from "./public/notifications.mjs";

test("unread badge distinguishes zero, overflow and unavailable counts", () => {
  assert.deepEqual(badgeState(0), {text:"0",label:"Alert notifications: 0 unread",active:false});
  assert.equal(badgeState(101).text,"99+");
  assert.equal(badgeState(101).active,true);
  assert.equal(badgeState(null).text,"—");
  assert.equal(badgeState(5,true).active,false);
});
const notification = {alert_id:9,asset_id:7,rule_id:"CNX-008",severity:"high",status:"open",
  detected_at:"2026-12-24T06:00:00Z",read_at:null};
test("notification shows review and personal read action only while unread",()=>{
  const payload={items:[notification],unread_count:1,window_days:7,has_more:false};
  const html=notificationList(payload);
  assert.match(html,/Threat intelligence indicator match/i);
  assert.match(html,/data-notification-read="9"/);
  assert.match(html,/data-notification-review="9"/);
  const read=notificationList({...payload,items:[{...notification,read_at:notification.detected_at}]});
  assert.doesNotMatch(read,/data-notification-read=/);
  assert.match(read,/data-notification-review="9"/);
});
test("inbox escapes unknown fields and does not inject untrusted class names",()=>{
  const x={...notification,rule_id:'<img src=x onerror=alert(1)>',asset_id:'<script>x</script>',
    severity:'" onclick="x',status:'<svg>'};
  const html=notificationList({items:[x,{...x,alert_id:'"><img'}],unread_count:1,window_days:7});
  assert.doesNotMatch(html,/<img|<script|<svg|onclick=/);
  assert.match(html,/&#60;script&#62;/);
  assert.match(html,/data-notification-review="9"/);
});
test("pagination and empty unread state",()=>{
  const html=notificationList({items:[],unread_count:0,window_days:7,has_more:true},25,25,true);
  assert.match(html,/No unread notifications/);
  assert.match(html,/data-step="-25"/);
  assert.match(html,/data-step="25"/);
});
