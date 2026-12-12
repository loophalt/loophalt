builder.WebHost.ConfigureKestrel(options => {
    options.Limits.KeepAliveTimeout = Timeout.InfiniteTimeSpan;
    options.Limits.RequestHeadersTimeout =
        System.Threading.Timeout.InfiniteTimeSpan;
});
