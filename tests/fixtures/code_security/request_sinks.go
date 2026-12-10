http.Get(r.URL.Query().Get("url"))
template.New("user").Parse(r.FormValue("template"))
http.Get("https://api.example.com")
