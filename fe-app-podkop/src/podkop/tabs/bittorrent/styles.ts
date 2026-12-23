// language=CSS
export const styles = `
/* The field that holds the statistics takes the whole width of its row, as that of the dashboard does
   (tabs/dashboard/styles.ts). It is a field of the section "settings", whose options the tab shows. */
#cbi-podkop-settings-_mount_node > output,
#cbi-podkop-settings-_mount_node > div {
    display: block;
    flex: 1 1 100%;
    width: 100%;
    min-width: 0;
    max-width: 100%;
    box-sizing: border-box;
}

#cbi-podkop-bittorrent > h3 {
    display: none;
}

.pdk_bittorrent {
    margin-top: 10px;
    border: 2px var(--background-color-low, rgba(128, 128, 128, 0.35)) solid;
    border-radius: 4px;
    padding: 10px;
    min-width: 0;
}

.pdk_bittorrent__title {
    display: flex;
    flex-wrap: wrap;
    gap: 4px 12px;
    align-items: baseline;
    margin-bottom: 6px;
}

.pdk_bittorrent__mode {
    opacity: 0.8;
    min-width: 0;
    overflow-wrap: anywhere;
}

.pdk_bittorrent__reset {
    margin-left: auto;
}

/* The rows of the statistics: blocks, not a table (renderBitTorrent). A row is "what" (the
   kind and the way) and "numbers" (sent, received, connections) on a wrapping flex line; every row
   has the same bases, so all of them wrap at the same width of the card and the numbers stay under
   the heads of their columns. Nothing here is wider than a word: the card never widens the page. */
.pdk_bittorrent__rows {
    min-width: 0;
}

.pdk_bittorrent__row {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    gap: 2px 12px;
    padding: 5px 0;
    border-bottom: 1px solid var(--background-color-low, rgba(128, 128, 128, 0.35));
}

.pdk_bittorrent__what {
    flex: 1 1 18em;
    min-width: 0;
    display: flex;
    flex-wrap: wrap;
    gap: 0 12px;
}

.pdk_bittorrent__kind,
.pdk_bittorrent__way {
    flex: 1 1 10em;
    min-width: 0;
    overflow-wrap: anywhere;
}

.pdk_bittorrent__way {
    opacity: 0.8;
}

.pdk_bittorrent__numbers {
    flex: 0 1 21em;
    min-width: 0;
    margin-left: auto;
    display: flex;
    gap: 0 8px;
}

.pdk_bittorrent__number {
    flex: 1 1 0;
    min-width: 0;
    text-align: right;
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
}

.pdk_bittorrent__open {
    font-size: 0.8em;
    opacity: 0.7;
    white-space: normal;
}

/* (the heads keep the font size of the rows: the bases above are in em, and a smaller font would
   wrap the heads at another width than the rows, their columns apart) */
.pdk_bittorrent__row--head {
    font-weight: 600;
    opacity: 0.85;
}

.pdk_bittorrent__row--head .pdk_bittorrent__way {
    opacity: 1;
}

/* a head is a word: smaller, so that it fits its third of a phone's card whole at the 16 px
   some themes have (the cells share their row evenly: their own font size moves no column), and
   it may break where the card is narrower still; a number may not */
.pdk_bittorrent__row--head .pdk_bittorrent__number {
    font-size: 0.85em;
    white-space: normal;
    overflow-wrap: anywhere;
}

.pdk_bittorrent__row--total {
    font-weight: 600;
    border-bottom: 0;
}

.pdk_bittorrent__empty {
    margin-top: 6px;
    overflow-wrap: anywhere;
}

/* what was blocked, and a mode that does not work: the text keeps the colour of the page's text, the
   colour is on the border (the warning colours of the themes are too pale to read) */
.pdk_bittorrent__blocked,
.pdk_bittorrent__problem {
    margin-top: 6px;
    padding-left: 8px;
    border-left: 3px solid var(--error-color-medium, red);
    overflow-wrap: anywhere;
}

.pdk_bittorrent__problem {
    border-left-color: var(--warn-color-medium, orange);
}

.pdk_bittorrent__note {
    margin-top: 4px;
    opacity: 0.85;
    overflow-wrap: anywhere;
}

.pdk_bittorrent__caption {
    margin-top: 6px;
    font-size: 0.85em;
    opacity: 0.7;
    overflow-wrap: anywhere;
}
`;
