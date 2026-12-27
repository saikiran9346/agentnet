"""System-owned task registry."""

from tasks.merge_intervals.spec import MERGE_INTERVALS_TASK
from tasks.parse_duration.spec import PARSE_DURATION_TASK

TASKS = {
    PARSE_DURATION_TASK.name: PARSE_DURATION_TASK,
    MERGE_INTERVALS_TASK.name: MERGE_INTERVALS_TASK,
}
