"use strict";
$("#download").onsubmit = event => {
  event.preventDefault();
  const data = new FormData(event.target);
  const file = encodeURIComponent(data.get("dataset")) + "." + encodeURIComponent(data.get("format"));
  const query = new URLSearchParams({limit:5000,offset:data.get("offset")});
  location.assign("/api/intelligence/exports/" + file + "?" + query);
};
