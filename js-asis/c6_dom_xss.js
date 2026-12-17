// CASE:C6 DOM-based XSS (plain browser JS). Snyk Customer code verbatim.
// vulnerable
const name = new URLSearchParams(location.search).get("name");
document.getElementById("welcome").innerHTML = "Hello " + name; // CASE:C6-query SINK

// also vulnerable: postMessage without origin check
window.addEventListener("message", e => {
  document.body.innerHTML = e.data; // CASE:C6-message SINK
});
