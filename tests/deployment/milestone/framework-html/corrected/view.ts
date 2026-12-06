import {html} from "lit";
export function preview(service, value) {
  service.sanitize(SecurityContext.HTML, value);
  return html`<span>${value}</span>`;
}
