import {unsafeHTML} from "lit/directives/unsafe-html.js";
export function preview(service, value) {
  service.bypassSecurityTrustHtml(value);
  return unsafeHTML(value);
}
