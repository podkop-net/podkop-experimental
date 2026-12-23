// language=CSS
export const styles = `
/* The field that holds the dashboard takes the whole width of its option's row, whatever its
   content asks, and no more. LuCI puts the field in an <output> in the row (.cbi-value), and most
   themes (bootstrap, openwrt2020, argon, aurora) lay the row out as a flex line, where an item is
   as wide as its content: the grids below (auto-fill) ask for little, so with short names of
   servers the dashboard of 0.8.19 took 65-76 % of its place on a desktop, the rest empty. As a flex
   item it could also grow to its widest unbreakable content: min-width 0. */
#cbi-podkop-dashboard-_mount_node > output,
#cbi-podkop-dashboard-_mount_node > div {
    display: block;
    flex: 1 1 100%;
    width: 100%;
    min-width: 0;
    max-width: 100%;
    box-sizing: border-box;
}

#cbi-podkop-dashboard > h3 {
    display: none;
}
    
.pdk_dashboard-page {
    width: 100%;
    min-width: 0;
    max-width: 100%;
    box-sizing: border-box;
    --dashboard-grid-columns: 4;
}

@media (max-width: 900px) {
    .pdk_dashboard-page {
        --dashboard-grid-columns: 2;
    }
}

/* The line of the state. The text keeps the colour of the page's text on the page's ground, the border
   and the icon tell the state: the warning colours of the themes are too pale to read (1.6:1 on white in
   Bootstrap, measured). It is no alert-message of LuCI: Argon fills .success and .warning whatever a page
   says (!important), and makes an alert-message a box of 20rem in the middle of the screen. */
#podkop-status {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-start;
    gap: 6px 10px;
    max-width: 100%;
    min-width: 0;
    margin: 10px 0 0;
    padding: 10px;
    box-sizing: border-box;
    border: 2px solid var(--background-color-low, rgba(128, 128, 128, 0.35));
    border-radius: 4px;
    /* (Argon sets the lines of a form's row far apart) */
    line-height: 1.4;
    --status-color: var(--primary-color-high, dodgerblue);
}

#podkop-status.pdk_dashboard-page__status--success {
    --status-color: var(--success-color-medium, green);
}

#podkop-status.pdk_dashboard-page__status--warning {
    --status-color: var(--warn-color-medium, orange);
}

#podkop-status.pdk_dashboard-page__status--error {
    --status-color: var(--error-color-medium, red);
}

#podkop-status:not(.skeleton) {
    border-color: var(--status-color);
}

.pdk_dashboard-page__status__icon {
    flex: 0 0 24px;
    width: 24px;
    height: 24px;
    color: var(--status-color);
}

.pdk_dashboard-page__status__icon svg {
    width: 24px;
    height: 24px;
}

.pdk_dashboard-page__status__text {
    flex: 1 1 14em;
    min-width: 0;
    overflow-wrap: anywhere;
}

.pdk_dashboard-page__status__note {
    margin-top: 4px;
}

.pdk_dashboard-page__status__note--warning {
    padding-left: 8px;
    border-left: 3px solid var(--warn-color-medium, orange);
}

.pdk_dashboard-page__status__buttons {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin-top: 8px;
}

/* (cbi-button without btn: the plain btn of Argon has pale words, 2.6:1) */
.pdk_dashboard-page__status__buttons .cbi-button {
    margin: 0;
}

/* (tabular figures: the rates change every 2 s, and the line must not shake) */
.pdk_dashboard-page__status__rates {
    margin-left: auto;
    text-align: right;
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
}

/* the router did not answer: what is below the line is of the last answer */
.pdk_dashboard-page--stale > :not(#dashboard-status-line) {
    opacity: 0.55;
}

/* The block of a rule: its name and how many of its servers answer, where its connections go, and the
   notes. The servers are inside it, unfolded by the button. */
.pdk_dashboard-page__rule {
    margin-top: 10px;
    padding: 8px 10px;
    border: 2px var(--background-color-low, rgba(128, 128, 128, 0.35)) solid;
    border-radius: 4px;
    min-width: 0;
    color: var(--text-color-high, inherit);
}

/* (Argon sets the lines of a form's row far apart; the servers stay as they are) */
.pdk_dashboard-page__rule > :not(.pdk_dashboard-page__rule__servers) {
    line-height: 1.4;
}

.pdk_dashboard-page__rule__head,
.pdk_dashboard-page__rule__way {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 2px 10px;
}

.pdk_dashboard-page__rule__name {
    flex: 1 1 10em;
    min-width: 0;
    overflow-wrap: anywhere;
}

.pdk_dashboard-page__rule__devices {
    margin-left: 8px;
    font-size: 0.85em;
}

.pdk_dashboard-page__rule__side {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: flex-end;
    gap: 2px 10px;
    margin-left: auto;
}

/* (tabular figures: the counts of the blocks stand under each other) */
.pdk_dashboard-page__rule__count {
    font-variant-numeric: tabular-nums;
}

.pdk_dashboard-page__rule .btn,
.pdk_dashboard-page__rule .cbi-button {
    margin: 0;
}

.pdk_dashboard-page__rule__way {
    min-width: 0;
    overflow-wrap: anywhere;
}

/* The state of a rule that is not the ordinary one: the text keeps the colour of the page's text, the
   colour is on the border (the warning colours of the themes are too pale to read). */
.pdk_dashboard-page__rule__way--warning,
.pdk_dashboard-page__rule__way--error,
.pdk_dashboard-page__rule__note--warning {
    padding-left: 8px;
    border-left: 3px solid var(--warn-color-medium, orange);
}

.pdk_dashboard-page__rule__way--error {
    border-left-color: var(--error-color-medium, red);
}

.pdk_dashboard-page__rule__note {
    margin-top: 4px;
    font-size: 0.9em;
    overflow-wrap: anywhere;
}

.pdk_dashboard-page__outbound-section {
    margin-top: 8px;
    padding-top: 8px;
    border-top: 1px solid var(--background-color-low, rgba(128, 128, 128, 0.35));
    min-width: 0;
}

.pdk_dashboard-page__outbound-section__actions {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: flex-end;
    gap: 6px 10px;
}

/* The columns of the grid go by the width the dashboard has, not the window's (a theme with a
   side menu leaves less): as many tiles of 150 px as fit, four at most (two fit a phone). The
   first rule stays for a browser without min() and max(), which drops the second when it reads
   it. */
.pdk_dashboard-page__outbound-grid {
    margin-top: 5px;
    display: grid;
    grid-template-columns: repeat(var(--dashboard-grid-columns), minmax(0, 1fr));
    grid-template-columns: repeat(auto-fill, minmax(min(100%, max(150px, calc((100% - 30px) / 4))), 1fr));
    grid-gap: 10px;
}

/* With fallbacks the tiles of a tier sit on its tint, two tints in turn: a cell of the grid per
   tile, the tint in its padding, which joins the tiles of a tier. The padding replaces the gap,
   and the margin keeps the tiles where the gap put them. */
.pdk_dashboard-page__outbound-grid--tiers {
    grid-gap: 0;
    margin-left: -5px;
    margin-right: -5px;
    /* (no gap, and 10 px wider: a cell of 160 px holds a tile of 150, and the columns change at
       the widths at which those of a rule without fallbacks do) */
    grid-template-columns: repeat(auto-fill, minmax(min(100%, max(160px, 25%)), 1fr));
}

.pdk_dashboard-page__outbound-grid__cell {
    position: relative;
    display: flex;
    flex-direction: column;
    min-width: 0;
    padding: 18px 5px 5px;
}

.pdk_dashboard-page__outbound-grid__cell > .pdk_dashboard-page__outbound-grid__item {
    flex: 1;
}

.pdk_dashboard-page__outbound-grid__cell--tint-0 {
    background: rgba(127, 127, 127, 0.1);
}

.pdk_dashboard-page__outbound-grid__cell--tint-1 {
    background: rgba(30, 144, 255, 0.12);
}

/* the name of a tier, over its first tile */
.pdk_dashboard-page__outbound-grid__tier {
    position: absolute;
    top: 2px;
    left: 7px;
    right: 5px;
    font-size: 11px;
    font-weight: 600;
    line-height: 14px;
    color: var(--text-color-high, inherit);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
}

.pdk_dashboard-page__outbound-grid__item {
    position: relative;
    border: 2px var(--background-color-low, rgba(128, 128, 128, 0.35)) solid;
    border-radius: 4px;
    padding: 10px;
    min-width: 0;
    overflow-wrap: anywhere;
    transition: border 0.2s ease;
}

/* a tap on the tile of a server opens its window */
.pdk_dashboard-page__outbound-grid__item--opens {
    cursor: pointer;
}

.pdk_dashboard-page__outbound-grid__item--opens:hover {
    border-color: var(--primary-color-high, dodgerblue);
}

/* The name is a button that looks like a name: whatever the theme gives a button is taken back
   (mobile.css of Bootstrap sets the size of its font with !important, and its buttons break inside a
   word). The focus is shown round the whole tile, which is what it opens. */
button.pdk_dashboard-page__outbound-grid__item__name {
    display: block;
    width: 100%;
    height: auto;
    min-height: 0;
    margin: 0;
    padding: 0;
    border: 0;
    border-radius: 0;
    background: none;
    box-shadow: none;
    text-shadow: none;
    color: inherit;
    font: inherit;
    font-size: inherit !important;
    font-weight: bold;
    line-height: inherit;
    text-align: left;
    text-transform: none;
    white-space: normal;
    word-break: normal;
    overflow-wrap: anywhere;
    cursor: pointer;
}

button.pdk_dashboard-page__outbound-grid__item__name:focus-visible {
    outline: none;
}

button.pdk_dashboard-page__outbound-grid__item__name:focus-visible::after {
    content: '';
    position: absolute;
    inset: -2px;
    border-radius: 4px;
    outline: 3px solid var(--primary-color-high, dodgerblue);
}

/* the marks stay under the pointer */
.pdk_dashboard-page__outbound-grid__item--active,
.pdk_dashboard-page__outbound-grid__item--active:hover {
    border-color: var(--success-color-medium, green);
}

/* the choice of a fallback of several servers, for when its turn comes */
.pdk_dashboard-page__outbound-grid__item--pick,
.pdk_dashboard-page__outbound-grid__item--pick:hover {
    border-style: dashed;
    border-color: var(--success-color-medium, green);
}

.pdk_dashboard-page__outbound-grid__item__footer {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 4px 8px;
    margin-top: 10px;
}

.pdk_dashboard-page__outbound-grid__item__check {
    container-type: inline-size;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 4px 8px;
    margin-top: 6px;
}

/* that the server is in use, and that it was chosen by hand */
.pdk_dashboard-page__outbound-grid__item__in-use {
    margin-top: 6px;
    font-size: 12px;
    line-height: 1.3;
}

/* The words keep the colour of the page's text, the colour of the verdict is on the border: as words
   the colours of the themes are too pale to read. Wraps between words only, whatever the tile above
   allows. A word wider than the tile (the longest label has 10 letters, about 0.6 em each) takes a
   smaller font; where the browser has no cqi, the 12px stays. At the very least it is cut, not out of
   the tile. */
.pdk_dashboard-page__outbound-grid__item__block {
    max-width: 100%;
    box-sizing: border-box;
    padding: 2px 8px;
    border: 2px solid var(--background-color-low, rgba(128, 128, 128, 0.6));
    border-radius: 4px;
    font-size: 12px;
    font-size: clamp(9px, calc((100cqi - 20px) / 6.5), 12px);
    font-weight: 600;
    line-height: 1.3;
    white-space: normal;
    overflow-wrap: normal;
    word-break: normal;
    overflow: hidden;
}

.pdk_dashboard-page__outbound-grid__item__block--ok {
    border-color: var(--success-color-medium, green);
}

.pdk_dashboard-page__outbound-grid__item__block--warn {
    border-color: var(--warn-color-medium, orange);
}

.pdk_dashboard-page__outbound-grid__item__block--error {
    border-color: var(--error-color-medium, red);
}

/* A delay and a loss are words too: their colour is on the mark before the delay, and on the line under
   the loss. */
[class*='__item__latency--']::before {
    content: '';
    display: inline-block;
    width: 8px;
    height: 8px;
    margin-right: 5px;
    border-radius: 50%;
    background: var(--latency-color);
}

.pdk_dashboard-page__outbound-grid__item__latency--empty {
    --latency-color: rgba(128, 128, 128, 0.6);
}

.pdk_dashboard-page__outbound-grid__item__latency--green {
    --latency-color: var(--success-color-medium, green);
}

.pdk_dashboard-page__outbound-grid__item__latency--yellow {
    --latency-color: var(--warn-color-medium, orange);
}

.pdk_dashboard-page__outbound-grid__item__latency--red {
    --latency-color: var(--error-color-medium, red);
}

.pdk_dashboard-page__outbound-grid__item__loss--warn,
.pdk_dashboard-page__outbound-grid__item__loss--error {
    border-bottom: 2px solid var(--warn-color-medium, orange);
}

.pdk_dashboard-page__outbound-grid__item__loss--error {
    border-bottom-color: var(--error-color-medium, red);
}

.pdk_dashboard-page__outbound-section__legend {
  font-size: 0.85em;
  opacity: 0.8;
  margin-top: 4px;
  overflow-wrap: anywhere;
}

/* the last test tells nothing of now: its number is grey, and how long ago it was stands under it */
.pdk_dashboard-page__outbound-grid__item__latency--old {
    --latency-color: rgba(128, 128, 128, 0.6);
    opacity: 0.75;
}

.pdk_dashboard-page__outbound-grid__item__ago {
    font-size: 0.85em;
    text-align: right;
    white-space: nowrap;
}

/* the line of the treatment: small, wraps between words, a too-wide word shrinks and is cut, so it never
   widens the tile (the same rule as the chip above) */
.pdk_dashboard-page__outbound-grid__item__cure {
    margin-top: 4px;
    max-width: 100%;
    font-size: 11px;
    font-size: clamp(9px, calc((100cqi - 12px) / 9), 11px);
    line-height: 1.3;
    white-space: normal;
    overflow-wrap: normal;
    word-break: normal;
    overflow: hidden;
}

/* the window of a server */
.pdk-server-window {
    overflow-wrap: anywhere;
}

.pdk-server-window p {
    margin: 0 0 8px;
}

.pdk-server-window .cbi-button {
    margin: 0;
    word-break: normal;
}

/* its blocks: the treatment of the server, and the choice of it for the rule */
.pdk-cure,
.pdk-server-window__choice {
    display: block;
    min-width: 0;
    margin: 10px 0;
    padding: 8px 10px;
    border: 1px solid var(--border-color-medium, rgba(128, 128, 128, 0.3));
    border-radius: 4px;
}

.pdk-cure__option {
    display: block;
    margin: 4px 0;
}

.pdk-cure__option--disabled {
    opacity: 0.8;
}

.pdk-cure__hint {
    font-size: 0.9em;
}

.pdk-cure__sni {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
    margin: 6px 0 2px 22px;
}

.pdk-cure__sni input {
    flex: 1 1 10em;
    min-width: 8em;
}

/* the line at the end of the page about treatments stored for servers not in use */
.pdk-cure-stale {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
    margin: 10px 0 0;
    padding: 6px 10px;
    border: 1px solid var(--border-color-medium, rgba(128, 128, 128, 0.3));
    border-radius: 4px;
}

`;
