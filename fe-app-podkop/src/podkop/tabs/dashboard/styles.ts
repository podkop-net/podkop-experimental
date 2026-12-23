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

/* The columns of the grid go by the width the dashboard has, not the window's (a theme with a
   side menu leaves less): as many tiles of 150 px as fit, four at most (two fit a phone). The
   first rule stays for a browser without min() and max(), which drops the second when it reads
   it. */

.pdk_dashboard-page__bittorrent {
    margin-top: 10px;
    border: 2px var(--background-color-low, rgba(128, 128, 128, 0.35)) solid;
    border-radius: 4px;
    padding: 10px;
    min-width: 0;
}

.pdk_dashboard-page__bittorrent.hidden {
    display: none;
}

.pdk_dashboard-page__bittorrent__title {
    display: flex;
    flex-wrap: wrap;
    gap: 4px 12px;
    align-items: baseline;
    margin-bottom: 6px;
}

.pdk_dashboard-page__bittorrent__mode {
    opacity: 0.8;
    min-width: 0;
    overflow-wrap: anywhere;
}

.pdk_dashboard-page__bittorrent__reset {
    margin-left: auto;
}

/* The rows of the card of BitTorrent: blocks, not a table (renderBitTorrent). A row is "what" (the
   kind and the way) and "numbers" (sent, received, connections) on a wrapping flex line; every row
   has the same bases, so all of them wrap at the same width of the card and the numbers stay under
   the heads of their columns. Nothing here is wider than a word: the card never widens the page. */
.pdk_dashboard-page__bittorrent__rows {
    min-width: 0;
}

.pdk_dashboard-page__bittorrent__row {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    gap: 2px 12px;
    padding: 5px 0;
    border-bottom: 1px solid var(--background-color-low, rgba(128, 128, 128, 0.35));
}

.pdk_dashboard-page__bittorrent__what {
    flex: 1 1 18em;
    min-width: 0;
    display: flex;
    flex-wrap: wrap;
    gap: 0 12px;
}

.pdk_dashboard-page__bittorrent__kind,
.pdk_dashboard-page__bittorrent__way {
    flex: 1 1 10em;
    min-width: 0;
    overflow-wrap: anywhere;
}

.pdk_dashboard-page__bittorrent__way {
    opacity: 0.8;
}

.pdk_dashboard-page__bittorrent__numbers {
    flex: 0 1 21em;
    min-width: 0;
    margin-left: auto;
    display: flex;
    gap: 0 8px;
}

.pdk_dashboard-page__bittorrent__number {
    flex: 1 1 0;
    min-width: 0;
    text-align: right;
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
}

.pdk_dashboard-page__bittorrent__open {
    font-size: 0.8em;
    opacity: 0.7;
    white-space: normal;
}

/* (the heads keep the font size of the rows: the bases above are in em, and a smaller font would
   wrap the heads at another width than the rows, their columns apart) */
.pdk_dashboard-page__bittorrent__row--head {
    font-weight: 600;
    opacity: 0.85;
}

.pdk_dashboard-page__bittorrent__row--head .pdk_dashboard-page__bittorrent__way {
    opacity: 1;
}

/* a head is a word: smaller, so that it fits its third of a phone's card whole at the 16 px
   some themes have (the cells share their row evenly: their own font size moves no column), and
   it may break where the card is narrower still; a number may not */
.pdk_dashboard-page__bittorrent__row--head .pdk_dashboard-page__bittorrent__number {
    font-size: 0.85em;
    white-space: normal;
    overflow-wrap: anywhere;
}

.pdk_dashboard-page__bittorrent__row--total {
    font-weight: 600;
    border-bottom: 0;
}

.pdk_dashboard-page__bittorrent__empty {
    padding: 8px 0;
    text-align: center;
    opacity: 0.7;
}

.pdk_dashboard-page__bittorrent__blocked {
    margin-top: 6px;
    color: var(--error-color-medium, red);
    overflow-wrap: anywhere;
}

.pdk_dashboard-page__bittorrent__note {
    margin-top: 4px;
    opacity: 0.85;
    overflow-wrap: anywhere;
}

.pdk_dashboard-page__bittorrent__caption {
    margin-top: 6px;
    font-size: 0.85em;
    opacity: 0.7;
    overflow-wrap: anywhere;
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
    border: 2px var(--background-color-low, rgba(128, 128, 128, 0.35)) solid;
    border-radius: 4px;
    padding: 10px;
    min-width: 0;
    overflow-wrap: anywhere;
    transition: border 0.2s ease;
}

.pdk_dashboard-page__outbound-grid__item--selectable {
    cursor: pointer;
}

.pdk_dashboard-page__outbound-grid__item--selectable:hover {
    border-color: var(--primary-color-high, dodgerblue);
}

/* the marks stay under the pointer: a tile just clicked shows it is in use */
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

button.pdk_dashboard-page__outbound-grid__item__check-button {
    min-height: 28px;
    padding: 2px 8px;
    font-size: 12px;
    line-height: normal;
}

/* Wraps between words only, whatever the tile above allows. A word wider than the tile (the longest
   label has 10 letters, about 0.6 em each) takes a smaller font; where the browser has no cqi, the
   12px stays. At the very least it is cut, not out of the tile. The theme on a phone sets
   button { font-size: 14px !important } (mobile.css), hence the !important here. */
button.pdk_dashboard-page__outbound-grid__item__block {
    min-height: 28px;
    max-width: 100%;
    padding: 2px 8px;
    border: 1px solid currentColor;
    border-radius: 4px;
    background: transparent;
    box-shadow: none;
    text-shadow: none;
    font-size: 12px !important;
    font-size: clamp(9px, calc((100cqi - 18px) / 6.5), 12px) !important;
    font-weight: 600;
    line-height: normal;
    white-space: normal;
    overflow-wrap: normal;
    word-break: normal;
    overflow: hidden;
    cursor: pointer;
}

button.pdk_dashboard-page__outbound-grid__item__block--ok {
    color: var(--success-color-medium, green);
}

button.pdk_dashboard-page__outbound-grid__item__block--warn {
    color: var(--warn-color-medium, orange);
}

button.pdk_dashboard-page__outbound-grid__item__block--error {
    color: var(--error-color-medium, red);
}

button.pdk_dashboard-page__outbound-grid__item__block--muted {
    color: var(--text-color-low, gray);
}

button.pdk_dashboard-page__outbound-grid__item__block--neutral {
    color: var(--text-color-high, inherit);
}

.pdk_dashboard-page__outbound-grid__item__type {}

.pdk_dashboard-page__outbound-grid__item__loss--ok {
  color: var(--text-color-medium, inherit);
}

.pdk_dashboard-page__outbound-grid__item__loss--warn {
  color: var(--warn-color-medium, orange);
}

.pdk_dashboard-page__outbound-grid__item__loss--error {
  color: var(--error-color-medium, red);
}

.pdk_dashboard-page__outbound-grid__item__loss--preliminary {
  opacity: 0.55;
}

.pdk_dashboard-page__outbound-section__legend {
  font-size: 0.85em;
  opacity: 0.75;
  margin-top: 4px;
  overflow-wrap: anywhere;
}

.pdk_dashboard-page__outbound-grid__item__latency--empty {
    color: var(--primary-color-low, rgba(128, 128, 128, 0.6));
}

.pdk_dashboard-page__outbound-grid__item__latency--green {
    color: var(--success-color-medium, green);
}

.pdk_dashboard-page__outbound-grid__item__latency--yellow {
    color: var(--warn-color-medium, orange);
}

.pdk_dashboard-page__outbound-grid__item__latency--red {
    color: var(--error-color-medium, red);
}

/* what the last "Test latency" found, under the median: small and muted, in the colour of text */
.pdk_dashboard-page__outbound-grid__item__latency-now {
    font-size: 0.8em;
    opacity: 0.8;
    color: var(--text-color-medium, inherit);
    text-align: right;
    white-space: nowrap;
}

/* the cure line: small and muted, wraps between words, a too-wide word shrinks and is cut, so it
   never widens the tile (the same rule as the chip above). As a button (it opens the window of the
   server) it keeps the look of the line. */
.pdk_dashboard-page__outbound-grid__item__cure {
    display: block;
    padding: 0;
    border: 0;
    background: none;
    color: inherit;
    text-align: left;
    cursor: pointer;
    margin-top: 4px;
    max-width: 100%;
    font-size: 11px;
    font-size: clamp(9px, calc((100cqi - 12px) / 9), 11px);
    opacity: 0.7;
    white-space: normal;
    overflow-wrap: normal;
    word-break: normal;
    overflow: hidden;
}

/* the treatment fieldset in the verdict window */
.pdk-cure {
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
    opacity: 0.5;
}

.pdk-cure__hint {
    opacity: 0.6;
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
