namespace Edr.Core;

public sealed class ClearBurst
{
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(2);
    public const int ListedLogs = 25;

    public sealed record Summary(int Count, string Who, List<string> Logs);

    private DateTime _start = DateTime.MinValue;
    private string _who = "";
    private int _more;
    private List<string> _logs = [];

    public bool Add(DateTime now, string who, string log)
    {
        if (now - _start < Window && who == _who)
        {
            _more++;
            if (_logs.Count < ListedLogs) _logs.Add(log);
            return true;
        }
        _start = now;
        _who = who;
        return false;
    }

    public Summary? TakeSummary(DateTime now)
    {
        if (_more == 0 || now - _start < Window) return null;
        var s = new Summary(_more, _who, _logs);
        _more = 0;
        _logs = [];
        return s;
    }
}
