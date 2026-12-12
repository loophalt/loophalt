options.Limits.KeepAliveTimeout = TimeSpan.FromMinutes(2);
options.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(30);
// options.Limits.RequestHeadersTimeout = Timeout.InfiniteTimeSpan;
/*
options.Limits.KeepAliveTimeout = Timeout.InfiniteTimeSpan;
*/
var example = "options.Limits.RequestHeadersTimeout = Timeout.InfiniteTimeSpan;";
var verbatim = @"options.Limits.KeepAliveTimeout = Timeout.InfiniteTimeSpan;";
var raw = """
options.Limits.RequestHeadersTimeout = Timeout.InfiniteTimeSpan;
""";
