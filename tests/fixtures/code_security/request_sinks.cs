httpClient.GetAsync(Request.Query["url"]);
RazorEngine.RunCompile(Request.Query["template"]);
httpClient.GetAsync("https://api.example.com");
