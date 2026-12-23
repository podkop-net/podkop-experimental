// language=CSS
import { BitTorrentTab, DashboardTab, DiagnosticTab } from './podkop';
import { PartialStyles } from './partials';

export const GlobalStyles = `
${BitTorrentTab.styles}
${DashboardTab.styles}
${DiagnosticTab.styles}
${PartialStyles}


/* A row of the provider's DNS has no address: no title of the hidden cell on a phone. LuCI
   marks the cell inactive only when the field is hidden later, not when the row is drawn so */
#cbi-podkop-dns_server .td.cbi-value-field.inactive,
#cbi-podkop-dns_server .td.cbi-value-field:has(> [data-field].hidden) {
    padding: 0;
}

#cbi-podkop-dns_server .td.cbi-value-field.inactive::before,
#cbi-podkop-dns_server .td.cbi-value-field:has(> [data-field].hidden)::before {
    content: none;
}

/* The apply bar (podkop/applyBar.ts) and the version bar under it (podkop/versionBar.ts): LuCI's
   alert-message, the text and the buttons in a row that wraps on a phone. Argon gives
   .alert-message a fixed width of 20rem (made for its centred notices), and the first div of
   #view a column (#view > div:first-child:not(.cbi-map, .Dashboard), stronger than one id: the
   text took 18em of height there): a bar takes the width of the page, in a row, by two ids. */
#view > #podkop-apply-bar,
#view > #podkop-version-bar,
#podkop-apply-bar,
#podkop-version-bar {
    display: flex;
    flex-direction: row;
    flex-wrap: wrap;
    align-items: center;
    gap: .5em 1em;
    width: auto;
    max-width: 100%;
    box-sizing: border-box;
}

#podkop-apply-bar .podkop-apply-text,
#podkop-version-bar .podkop-apply-text {
    flex: 1 1 18em;
    min-width: 0;
    margin: 0;
    overflow-wrap: anywhere;
}

#podkop-apply-bar .podkop-apply-actions,
#podkop-version-bar .podkop-apply-actions {
    display: flex;
    flex-wrap: wrap;
    gap: .5em;
}

#podkop-apply-bar .podkop-apply-actions .btn,
#podkop-version-bar .podkop-apply-actions .btn {
    margin: 0;
}

/* What a Save of a window did not take (podkop/windowSave.ts), above its buttons; argon's width as
   for the bars. The refused field and its tab are marked by podkop itself: the class of LuCI has no
   look in some themes, and one that hides the select for a list of its own hides the mark with it.
   So the frame goes round the whole field, close to it: farther off it meets the word above it on a
   phone. */
#modal_overlay .pdk-window-problems {
    width: auto;
    max-width: 100%;
    margin: 1em 0;
    box-sizing: border-box;
    text-align: left;
    white-space: pre-line;
    overflow-wrap: anywhere;
}

#modal_overlay [data-field]:not(.hidden):has(.cbi-input-invalid):not(:has([data-field] .cbi-input-invalid)) {
    outline: 2px solid #d9534f;
    border-radius: 4px;
}

#modal_overlay .cbi-tabmenu > li[data-errors] > a {
    box-shadow: inset 0 -3px 0 #d9534f;
}

/* material puts a second description beside the first, half transparent */
#modal_overlay .pdk-above-note,
#modal_overlay .pdk-devices-note {
    display: block;
    opacity: 1;
}

/* the name of a rule in it may be longer than the window of a phone is wide */
#modal_overlay .pdk-above-note .btn {
    margin: .4em 0 0;
    max-width: 100%;
    height: auto;
    white-space: normal;
    overflow-wrap: anywhere;
    text-align: left;
}

/* What the router left out of the settings, at its place (podkop/notices.ts): the text in the colour of
   the page, the line beside it tells what was lost from what is only worth knowing */
.pdk-notices {
    margin: .4em 0 0;
    /* argon gives a field the height of its input */
    line-height: 1.4;
    text-align: left;
    overflow-wrap: anywhere;
    white-space: normal;
}

.pdk-notice {
    border-left: 3px solid #d9534f;
    padding-left: .5em;
    margin: .3em 0 0;
}

.pdk-notice-note {
    border-left-color: #8a8a8a;
}

.pdk-left .pdk-ready {
    display: none;
}

.pdk-problems > li {
    margin: 0 0 .6em;
    /* bootstrap has the text of a list in a grey that is too light to read */
    color: inherit;
    overflow-wrap: anywhere;
}

/* The words of a warning: these two themes write them on orange in a colour of 3.98:1 and 2.96:1 (measured) */
[data-pdk-theme="argon"] #podkop-apply-bar.warning .podkop-apply-text,
[data-pdk-theme="openwrt2020"] #podkop-apply-bar.warning .podkop-apply-text,
[data-pdk-theme="openwrt2020"] #modal_overlay .pdk-window-problems {
    color: #000;
}

/* Centered class helper */
.centered {
    display: flex;
    align-items: center;
    justify-content: center;
}

/* Rotate class helper */
.rotate {
    animation: spin 1s linear infinite;
}

@keyframes spin {
    from { transform: rotate(0deg); }
    to { transform: rotate(360deg); }
}

/* Skeleton styles*/
.skeleton {
    background-color: var(--background-color-low, rgba(128, 128, 128, 0.2));
    border-radius: 4px;
    position: relative;
    overflow: hidden;
}

.skeleton::after {
    content: '';
    position: absolute;
    top: 0;
    left: -150%;
    width: 150%;
    height: 100%;
    background: linear-gradient(
            90deg,
            transparent,
            rgba(160, 160, 160, 0.25),
            transparent
    );
    animation: skeleton-shimmer 1.6s infinite;
}

@keyframes skeleton-shimmer {
    100% {
        left: 150%;
    }
}
/* Toast */
.toast-container {
    position: fixed;
    bottom: 30px;
    left: 50%;
    transform: translateX(-50%);
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 10px;
    z-index: 9999;
    font-family: system-ui, sans-serif;
}

.toast {
    opacity: 0;
    transform: translateY(10px);
    transition: opacity 0.3s ease, transform 0.3s ease;
    padding: 10px 16px;
    border-radius: 6px;
    color: #fff;
    font-size: 14px;
    box-shadow: 0 2px 8px rgba(0, 0, 0, 0.2);
    min-width: 220px;
    max-width: 340px;
    text-align: center;
}

.toast-success {
    background-color: #28a745;
}

.toast-error {
    background-color: #dc3545;
}

.toast.visible {
    opacity: 1;
    transform: translateY(0);
}
`;
