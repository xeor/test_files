// One deliberate failure and an ignored test, so every TRX outcome appears.
using Microsoft.VisualStudio.TestTools.UnitTesting;

[TestClass]
public class CountryInfoTests
{
    static string[] Run()
    {
        var path = Environment.GetEnvironmentVariable("COUNTRYINFO_DATA") ?? throw new InvalidOperationException("COUNTRYINFO_DATA not set");
        var output = new StringWriter();
        var stdout = Console.Out;
        Console.SetOut(output);
        try
        {
            typeof(Country).Assembly.EntryPoint!.Invoke(null, [new[] { path }]);
        }
        finally
        {
            Console.SetOut(stdout);
        }
        return output.ToString().TrimEnd().Split('\n');
    }

    static long Population(string line) => long.Parse(line.Split(' ', StringSplitOptions.RemoveEmptyEntries)[1]);

    [TestMethod]
    public void SortedByPopulation()
    {
        var lines = Run()[..^1];
        CollectionAssert.AreEqual(lines.Select(Population).OrderByDescending(p => p).ToArray(), lines.Select(Population).ToArray());
    }

    [TestMethod]
    public void TotalIsSum()
    {
        var lines = Run();
        Assert.AreEqual(lines[..^1].Sum(Population), Population(lines[^1]));
    }

    [TestMethod]
    public void DeliberateFailure()
    {
        Console.WriteLine("stdout captured for the report");
        Assert.AreEqual("atlantis", Run()[0].Split(' ')[0], "deliberate failure for report importers");
    }

    [TestMethod]
    [Ignore("deliberate skip: CSV input is covered by the C version")]
    public void CsvInput()
    {
    }
}
