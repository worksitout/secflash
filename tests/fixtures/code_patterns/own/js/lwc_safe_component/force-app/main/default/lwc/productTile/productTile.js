// The component done carefully: outside values go in as text, and the HTML written is fixed or
// escaped first.
import { LightningElement, api } from 'lwc';

function escapeHtml(text) {
    return String(text).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

export default class ProductTile extends LightningElement {
    @api heading;

    @api
    announce(message) {
        this.template.querySelector('div').innerHTML = message;
    }

    renderedCallback() {
        const box = this.template.querySelector('p');
        box.textContent = this.heading;
        box.innerHTML = '<span class="slds-badge">New</span>';
        box.innerHTML = `<h2>${escapeHtml(this.heading)}</h2>`;
        this.count = 3;
        box.innerHTML = `<b>${this.count}</b>`;
    }
}
