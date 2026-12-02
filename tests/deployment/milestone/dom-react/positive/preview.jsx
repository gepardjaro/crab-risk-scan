const label = "Preview";

export function setLabel(element) {
  element.innerHTML = label;
}

export function Preview() {
  return <span dangerouslySetInnerHTML={{ __html: label }} />;
}
