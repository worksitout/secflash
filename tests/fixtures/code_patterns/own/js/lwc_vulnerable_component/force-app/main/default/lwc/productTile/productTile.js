// A Lightning Web Component that writes values from outside into an lwc:dom="manual" element as
// HTML: a record handed in by the page, the search box, a message and the page's address.
import { LightningElement, api } from 'lwc';

export default class ProductTile extends LightningElement {
    @api heading;
    _product;

    @api
    get product() {
        return this._product;
    }
    set product(value) {
        this._product = value;
        this.name = value.Name;
    }

    handleSearch(event) {
        this.searchKey = event.target.value;
    }

    handleFilterChange(message) {
        this.filters = message.filters;
    }

    connectedCallback() {
        this.sub = subscribe(this.messageContext, FILTERS, (message) => this.handleFilterChange(message));
        this.route = decodeURIComponent(window.location.pathname.split('/').pop());
    }

    renderedCallback() {
        const box = this.template.querySelector('p');
        box.innerHTML = this.name;  // expect: own-js-lwc-xss
        box.insertAdjacentHTML('beforeend', `<b>${this.searchKey}</b>`);  // expect: own-js-lwc-xss
        const key = this.filters.searchKey;
        box.innerHTML = `Searched for ${key}`;  // expect: own-js-lwc-xss
        box.outerHTML = '<h2>' + this.heading + '</h2>';  // expect: own-js-lwc-xss
        box.innerHTML = this.route;  // expect: own-js-lwc-xss
    }
}
