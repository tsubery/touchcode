// Background: opens the codes window and enforces the settings page's
// auto-lock. All crypto and network work runs in extension pages (WebAuthn is
// not available in service workers).
import { ext } from './lib/ext.js';
import { createLogger } from './lib/log.js';
import { AUTOLOCK_ALARM, initLogging, expireSession } from './lib/store.js';

const log = createLogger('background');

// A window rather than the toolbar popup: the security key prompt takes focus,
// which closes popups (always in Firefox, with OS dialogs in Chrome).
ext().action.onClicked.addListener(async (tab) => {
  await initLogging();
  log.info('opening codes window', { tabId: tab?.id });
  const url = ext().runtime.getURL(`codes.html${tab?.id >= 0 ? `?tab=${tab.id}` : ''}`);
  await ext().windows.create({ url, type: 'popup', width: 420, height: 600, focused: true });
});

ext().alarms.onAlarm.addListener(async (alarm) => {
  await initLogging();
  log.debug('alarm fired', alarm.name);
  if (alarm.name === AUTOLOCK_ALARM) await expireSession(); // Expire only if the current deadline has passed.
});

ext().runtime.onInstalled.addListener(async (details) => {
  await initLogging();
  log.info('installed/updated', { reason: details.reason, origin: globalThis.location?.origin });
  if (details.reason === 'install') await ext().runtime.openOptionsPage();
});
