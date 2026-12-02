var solutionFile = "./NomDePlume.slnx";
var projectPath = "./src/NomDePlume/NomDePlume.csproj";
var testProjectPath = "./tests/NomDePlume.Tests/NomDePlume.Tests.csproj";

var target = Argument("target", "Build");
var configuration = Argument("configuration", "Debug");

Task("Clean")
    .Description("Removes all build artifacts.")
    .WithCriteria(c => HasArgument("rebuild"))
    .Does(() => Information("Removing build artifacts..."))
    .DoesForEach(GetDirectories("./{src,tests}/**/{obj,bin,lib,TestResults}"), dir =>
    {
        if (!DirectoryExists(dir))
        {
            Debug($"[DEBUG] {dir} does not exist. Skipping.");
            return;
        }

        Debug($"[DEBUG] Cleaning {dir.FullPath}...");
        DeleteDirectory(dir, new DeleteDirectorySettings() { Recursive = true, Force = true, });
        Debug($"[DEBUG] Cleaned {dir.FullPath}.");
    })
    .Does(() => Information("Done."));

Task("Restore")
    .Description("Restore NuGet Packages.")
    .IsDependentOn("Clean")
    .Does(() => Information("Restoring NuGet Packages..."))
    .Does(() => DotNetRestore(solutionFile));

Task("Build")
    .Description("Build the solution.")
    .IsDependentOn("Restore")
    .Does(() => Information("Building the Nom de Plume Tool..."))
    .Does(() => DotNetBuild(projectPath, new DotNetBuildSettings
    {
        Configuration =  configuration,
        NoRestore = true,
        
    }));

Task("Test")
    .Description("Runs the Nom de Plume Test Suite.")
    .IsDependentOn("Build")
    .Does(() => Information("Running Nom de Plume Test Suite..."))
    .Does(() => DotNetBuild(testProjectPath))
    .Does(() => DotNetTest(testProjectPath, new DotNetTestSettings
    {
        Configuration =  configuration,
        NoBuild = true
    }));

Task("Publish")
    .Description("Publish Nom de Plume as an AOT .NET Tool.")
    .IsDependentOn("Restore")
    .IsDependentOn("Test")
    .Does(() => Information("Publishing Nom de Plume as an AOT .NET Tool..."))
    .Does(() =>
    {
        if (configuration != "Release")
        {
            Warning($"Publishing application in {configuration} configuration instead of Release. Ensure this is intended.");
        }
    })
    .Does(() => DotNetPublish(projectPath,
             new DotNetPublishSettings() { NoRestore = true, NoBuild = true, Configuration = configuration }));

await RunTargetAsync(target);
