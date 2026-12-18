const siteRoute = url.pathname.match(
  /^\/site\/([a-z0-9-]+)\/?$/
);

if (siteRoute) {
  const assetUrl = new URL("/site.html", url.origin);

  assetUrl.searchParams.set("slug", siteRoute[1]);

  return env.ASSETS.fetch(
    new Request(assetUrl.toString(), request)
  );
}
