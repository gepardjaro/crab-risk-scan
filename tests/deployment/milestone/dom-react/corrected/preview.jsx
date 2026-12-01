const label = "Preview";

export function setLabel(element) {
  element.textContent = label;
}

export function Preview() {
  return <span>{label}</span>;
}
