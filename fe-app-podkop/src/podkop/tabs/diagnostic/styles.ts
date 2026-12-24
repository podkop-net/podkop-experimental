// language=CSS
export const styles = `

/* (the field takes the whole row of its option: see the dashboard's styles) */
#cbi-podkop-diagnostic-_mount_node > output,
#cbi-podkop-diagnostic-_mount_node > div {
    display: block;
    flex: 1 1 100%;
    width: 100%;
    min-width: 0;
    max-width: 100%;
    box-sizing: border-box;
}

#cbi-podkop-diagnostic > h3 {
    display: none;
}

.pdk_diagnostic-page {
    display: grid;
    grid-template-columns: 2fr 1fr;
    grid-column-gap: 10px;
    align-items: start;
}

@media (max-width: 800px) {
    .pdk_diagnostic-page {
        grid-template-columns: 1fr;
    }
}

.pdk_diagnostic-page__right-bar {
    display: grid;
    grid-template-columns: 1fr;
    grid-row-gap: 10px;
}

.pdk_diagnostic-page__right-bar__wiki {
    border: 2px var(--background-color-low, rgba(128, 128, 128, 0.35)) solid;
    border-radius: 4px;
    padding: 10px;

    display: grid;
    grid-template-columns: auto;
    grid-row-gap: 10px;
}

.pdk_diagnostic-page__right-bar__wiki--warning {
    border: 2px var(--warn-color-medium, orange) solid;
}
.pdk_diagnostic-page__right-bar__wiki--error {
    border: 2px var(--error-color-medium, red) solid;
}

.pdk_diagnostic-page__right-bar__wiki__content {
    display: grid;
    grid-template-columns: 1fr 5fr;
    grid-column-gap: 10px;
}

.pdk_diagnostic-page__right-bar__wiki__texts {}

.pdk_diagnostic-page__right-bar__actions {
    border: 2px var(--background-color-low, rgba(128, 128, 128, 0.35)) solid;
    border-radius: 4px;
    padding: 10px;

    display: grid;
    grid-template-columns: auto;
    grid-row-gap: 10px;

}

.pdk_diagnostic-page__right-bar__system-info {
    border: 2px var(--background-color-low, rgba(128, 128, 128, 0.35)) solid;
    border-radius: 4px;
    padding: 10px;

    display: grid;
    grid-template-columns: auto;
    grid-row-gap: 10px;
}

.pdk_diagnostic-page__right-bar__system-info__title {

}

.pdk_diagnostic-page__right-bar__system-info__row {
    display: grid;
    grid-template-columns: auto 1fr;
    grid-column-gap: 5px;
}

.pdk_diagnostic-page__right-bar__system-info__row__tag {
    padding: 2px 4px;
    border: 1px transparent solid;
    border-radius: 4px;
    margin-left: 5px;
}

/* the kind is told by the border; the text keeps the colour of the page's text, since the tag
   carries a version to read (the warning colour on white is 1.6:1 in Bootstrap, measured) */
.pdk_diagnostic-page__right-bar__system-info__row__tag--warning {
    border: 1px var(--warn-color-medium, orange) solid;
}

.pdk_diagnostic-page__right-bar__system-info__row__tag--success {
    border: 1px var(--success-color-medium, green) solid;
}

/* the base border is transparent: a neutral tag has one in a grey of the theme, or in the
   colour of the text */
.pdk_diagnostic-page__right-bar__system-info__row__tag--neutral {
    border: 1px var(--text-color-medium, currentColor) solid;
}

.pdk_diagnostic-page__left-bar {
    display: grid;
    grid-template-columns: 1fr;
    grid-row-gap: 10px;
}

.pdk_diagnostic-page__run_check_wrapper {}

.pdk_diagnostic-page__run_check_wrapper button {
    width: 100%;
}

.pdk_diagnostic-page__checks {
    display: grid;
    grid-template-columns: 1fr;
    grid-row-gap: 10px;
}

.pdk_diagnostic_alert {
    border: 2px var(--background-color-low, rgba(128, 128, 128, 0.35)) solid;
    border-radius: 4px;

    display: grid;
    grid-template-columns: 24px 1fr;
    grid-column-gap: 10px;
    align-items: center;
    padding: 10px;
}

.pdk_diagnostic_alert--loading {
    border: 2px var(--primary-color-high, dodgerblue) solid;
}

/* the state is told by the border and the icon; the words keep the colour of the page's text (yellow
   on white is 1.6:1 in Bootstrap, measured) */
.pdk_diagnostic_alert--warning {
    border: 2px var(--warn-color-medium, orange) solid;
}

.pdk_diagnostic_alert--warning > .pdk_diagnostic_alert__icon {
    color: var(--warn-color-medium, orange);
}

.pdk_diagnostic_alert--error {
    border: 2px var(--error-color-medium, red) solid;
}

.pdk_diagnostic_alert--error > .pdk_diagnostic_alert__icon {
    color: var(--error-color-medium, red);
}

.pdk_diagnostic_alert--success {
    border: 2px var(--success-color-medium, green) solid;
}

.pdk_diagnostic_alert--success > .pdk_diagnostic_alert__icon {
    color: var(--success-color-medium, green);
}

.pdk_diagnostic_alert--skipped {}

.pdk_diagnostic_alert__content {}

.pdk_diagnostic_alert__title {
    display: block;
}

.pdk_diagnostic_alert__description {}

.pdk_diagnostic_alert__summary {
    margin-top: 10px;
}

.pdk_diagnostic_alert__summary__item {
    display: grid;
    grid-template-columns: 16px auto 1fr;
    grid-column-gap: 10px;
}

.pdk_diagnostic_alert__summary__item--error > .pdk_diagnostic_alert__summary__item__icon {
    color: var(--error-color-medium, red);
}

.pdk_diagnostic_alert__summary__item--warning > .pdk_diagnostic_alert__summary__item__icon {
    color: var(--warn-color-medium, orange);
}

.pdk_diagnostic_alert__summary__item--success > .pdk_diagnostic_alert__summary__item__icon {
    color: var(--success-color-medium, green);
}

.pdk_diagnostic_alert__summary__item__icon {
    width: 16px;
    height: 16px;
}

.pdk_diagnostic_alert__summary__note {
    grid-column: 2 / -1;
    margin-bottom: 6px;
}

.pdk_diagnostic_alert__summary__servers {
    grid-column: 2 / -1;
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(min(240px, 100%), 1fr));
    column-gap: 24px;
    margin-bottom: 6px;
}

.pdk_diagnostic_alert__summary__server {
    display: flex;
    justify-content: space-between;
    gap: 10px;
    min-width: 0;
    font-variant-numeric: tabular-nums;
}

.pdk_diagnostic_alert__summary__server span:first-child {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
}

.pdk_diagnostic_alert__summary__server--silent {
    color: var(--error-color-medium, red);
}
`;
