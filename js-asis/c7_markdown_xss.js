// CASE:C7 Stored XSS through Markdown (as-is reading: exported function, no caller). Snyk Customer line verbatim.
import { marked } from "marked";

export function render(element, comment) {
  element.innerHTML = marked.parse(comment.body);   // raw HTML allowed by default // CASE:C7 SINK
}
