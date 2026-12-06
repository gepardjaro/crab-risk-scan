import DOMPurify from "dompurify";

export function preview(node) {
  const fragment = window.location.hash;
  node.textContent = fragment;
  node.appendChild(document.createTextNode(fragment));
  node.innerHTML = DOMPurify.sanitize(fragment);
  node.innerHTML = "<b>Preview</b>";
  node.href = "/lookup?q=" + encodeURIComponent(fragment);
  const target = new URL(window.location.search, document.baseURI);
  if (target.protocol === "https:") {
    node.src = target.href;
  }
  return <section>{fragment}</section>;
}

export function staticMarkup() {
  return <section dangerouslySetInnerHTML={{__html: "<b>Preview</b>", label: window.location.hash}} />;
}
