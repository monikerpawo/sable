'use strict';

// Wake the event page. Firefox does not start an MV3 background until an event
// reaches it, and a content script is the one sender both browsers give us. The
// ping also confirms the extension is alive.
try {
  document.documentElement.setAttribute('data-sable-wake', '1');
  chrome.runtime.sendMessage({ type: 'sable-ping' }, () => void chrome.runtime.lastError);
  // `#sable-popup` on any page opens the popup as a tab (handy for testing and
  // for a browser whose toolbar button is hidden).
  if (location.hash === '#sable-popup') window.open(chrome.runtime.getURL('popup.html'));
} catch (e) { /* popup-only contexts have no content script */ }
