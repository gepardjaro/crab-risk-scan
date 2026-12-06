import DOMPurify from "dompurify";

export function preview(node, sanitize) {
  const fragment = window.location.hash;
  node.innerHTML = fragment;
  node.outerHTML = document.querySelector("input").value;
  node.insertAdjacentHTML("beforeend", DOMPurify.sanitize(fragment) + fragment);
  document.write(sanitize(fragment));
  const policy = trustedTypes.createPolicy("fixture", {createHTML: (value) => value});
  node.innerHTML = policy.createHTML(fragment);
  node.href = window.location.search;
  node.setAttribute("src", "/lookup?q=" + fragment);
  return <section dangerouslySetInnerHTML={{__html: fragment}} />;
}
