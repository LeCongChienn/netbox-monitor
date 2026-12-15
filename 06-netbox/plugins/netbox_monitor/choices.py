# Các bộ lựa chọn dùng chung (mức độ nghiêm trọng kiểu Zabbix, toán tử trigger, chế độ bảo trì)
from utilities.choices import ChoiceSet


class SeverityChoices(ChoiceSet):
    INFO = 'info'
    WARNING = 'warning'
    AVERAGE = 'average'
    HIGH = 'high'
    DISASTER = 'disaster'

    CHOICES = [
        (INFO, 'Information', 'cyan'),
        (WARNING, 'Warning', 'yellow'),
        (AVERAGE, 'Average', 'orange'),
        (HIGH, 'High', 'red'),
        (DISASTER, 'Disaster', 'dark'),
    ]


# Thứ tự mức độ để so sánh (Action.min_severity, sắp xếp problem)
SEVERITY_LEVEL = {
    SeverityChoices.INFO: 1,
    SeverityChoices.WARNING: 2,
    SeverityChoices.AVERAGE: 3,
    SeverityChoices.HIGH: 4,
    SeverityChoices.DISASTER: 5,
}


class OperatorChoices(ChoiceSet):
    GT = 'gt'
    GE = 'ge'
    LT = 'lt'
    LE = 'le'
    EQ = 'eq'
    NE = 'ne'

    CHOICES = [
        (GT, '>'),
        (GE, '>='),
        (LT, '<'),
        (LE, '<='),
        (EQ, '='),
        (NE, '!='),
    ]


OPERATOR_FUNC = {
    OperatorChoices.GT: lambda v, t: v > t,
    OperatorChoices.GE: lambda v, t: v >= t,
    OperatorChoices.LT: lambda v, t: v < t,
    OperatorChoices.LE: lambda v, t: v <= t,
    OperatorChoices.EQ: lambda v, t: v == t,
    OperatorChoices.NE: lambda v, t: v != t,
}


class MaintenanceModeChoices(ChoiceSet):
    NO_ALERT = 'no_alert'
    SILENT = 'silent'

    CHOICES = [
        (NO_ALERT, 'With problems, no notifications', 'yellow'),
        (SILENT, 'No problems (silent)', 'gray'),
    ]


class ProblemStatusChoices(ChoiceSet):
    ACTIVE = 'active'
    RESOLVED = 'resolved'

    CHOICES = [
        (ACTIVE, 'Active', 'red'),
        (RESOLVED, 'Resolved', 'green'),
    ]
