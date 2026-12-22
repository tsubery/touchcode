# Code fields that detection misses

**Status:** parked on 2026-12-22. No real site has needed this yet. Pick it up when one does, and start by adding that site's HTML to the fill cases in `extension/tests/e2e/run.mjs`.

## Today

`fillOtpInPage` in `extension/src/lib/fill.js` looks at the visible `<input>` elements of the top page:

- **Autofill** uses six to eight one-digit boxes, or the only empty field that is marked `autocomplete="one-time-code"` or has a code-like name, ID, placeholder, label or class. Otherwise it fills nothing.
- **The Fill button** uses the one-digit boxes if there are any, then the focused field, then the same clues.

**Workaround for a missed field:** click it on the page, then press **Fill**, or copy the code.

If a site is missed only because of an unusual field name, extend the patterns in `fill.js`. That needs none of the below.

## Idea 1: look inside web components

`document.querySelectorAll` doesn't see into shadow DOM, so a field inside a web component is missed. The workaround fails too, because `document.activeElement` is then the component, not the input.

- Search open shadow roots recursively, and follow `shadowRoot.activeElement` to find the focused field.
- Closed shadow roots stay out of reach, short of extra browser-specific APIs.

## Idea 2: "Remember this field"

For fields that detection can't recognize. Nobody should have to write a CSS selector by hand.

1. Autofill finds nothing. The person clicks the field and presses **Fill**, as today.
2. Touchcode offers to remember that field for the domain.
3. Next time, autofill uses it.

Design notes:

- Store the selector per domain in the entry, inside the encrypted payload, like `autofill_off`. Make it optional, so that older vaults stay valid.
- Show it under **Domains**, where it can be edited or removed.
- Prefer stable attributes (`name`, `id`, `autocomplete`) over generated class names or positions.
- If it matches no field, or more than one, fall back to normal detection.
- It only chooses the field. The domain check stays as it is, and autofill still skips fields that aren't empty.
- Saving needs an unlocked vault, but the codes window never opens a session. Either ask for another touch, or keep the data key until the window closes, which weakens what the README says about that window.

## Not covered by either: embedded frames

Fill runs in the top page only (`allFrames: false`). Reaching a field in a frame from another domain would probably need more host permissions, and the domain check would have to consider the frame's address as well as the page's. Decide that separately.
