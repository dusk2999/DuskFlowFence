using DuskFlowFence.Service;

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options =>
{
    options.ServiceName = "DuskFlowFence";
});
builder.Services.AddHostedService<Worker>();

var host = builder.Build();
host.Run();
