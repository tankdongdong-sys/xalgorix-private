package web

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// cronExpr implements a minimal 5-field cron expression parser:
//
//	┌───────────── minute (0–59)
//	│ ┌───────────── hour (0–23)
//	│ │ ┌───────────── day of month (1–31)
//	│ │ │ ┌───────────── month (1–12)
//	│ │ │ │ ┌───────────── day of week (0–6, 0=Sunday)
//	│ │ │ │ │
//	* * * * *
//
// Supported syntax per field:
//   - *        — every value
//   - N        — exact value
//   - N-M      — range (inclusive)
//   - N-M/S    — range with step
//   - */S      — every S-th value
//   - N,M,K    — list of values/ranges
//
// Day-of-month and day-of-week are OR-combined when both are non-wildcard
// (standard cron behaviour).
type cronExpr struct {
	minute fieldSet
	hour   fieldSet
	dom    fieldSet // day of month
	month  fieldSet
	dow    fieldSet // day of week (0=Sun)
}

// fieldSet represents a set of allowed values for one cron field.
type fieldSet struct {
	values map[int]bool
	wild   bool // true means "all values"
}

// parseCronExpr parses a 5-field cron expression string.
func parseCronExpr(expr string) (*cronExpr, error) {
	fields := strings.Fields(expr)
	if len(fields) != 5 {
		return nil, fmt.Errorf("cron expression must have 5 fields (got %d): %q", len(fields), expr)
	}

	minute, err := parseField(fields[0], 0, 59)
	if err != nil {
		return nil, fmt.Errorf("minute field: %w", err)
	}
	hour, err := parseField(fields[1], 0, 23)
	if err != nil {
		return nil, fmt.Errorf("hour field: %w", err)
	}
	dom, err := parseField(fields[2], 1, 31)
	if err != nil {
		return nil, fmt.Errorf("day-of-month field: %w", err)
	}
	month, err := parseField(fields[3], 1, 12)
	if err != nil {
		return nil, fmt.Errorf("month field: %w", err)
	}
	dow, err := parseField(fields[4], 0, 6)
	if err != nil {
		return nil, fmt.Errorf("day-of-week field: %w", err)
	}

	return &cronExpr{
		minute: minute,
		hour:   hour,
		dom:    dom,
		month:  month,
		dow:    dow,
	}, nil
}

// parseField parses a single cron field expression into a fieldSet.
func parseField(s string, min, max int) (fieldSet, error) {
	fs := fieldSet{values: make(map[int]bool)}

	parts := strings.Split(s, ",")
	for _, part := range parts {
		if err := parseFieldPart(part, min, max, &fs); err != nil {
			return fs, err
		}
	}

	return fs, nil
}

func parseFieldPart(part string, min, max int, fs *fieldSet) error {
	// Handle step
	var step int = 1
	if idx := strings.Index(part, "/"); idx >= 0 {
		stepStr := part[idx+1:]
		var err error
		step, err = strconv.Atoi(stepStr)
		if err != nil || step <= 0 {
			return fmt.Errorf("invalid step %q", stepStr)
		}
		part = part[:idx]
	}

	// Determine range
	var rangeMin, rangeMax int
	if part == "*" {
		fs.wild = true
		rangeMin = min
		rangeMax = max
	} else if idx := strings.Index(part, "-"); idx >= 0 {
		var err error
		rangeMin, err = strconv.Atoi(part[:idx])
		if err != nil {
			return fmt.Errorf("invalid range start %q", part[:idx])
		}
		rangeMax, err = strconv.Atoi(part[idx+1:])
		if err != nil {
			return fmt.Errorf("invalid range end %q", part[idx+1:])
		}
		if rangeMin < min || rangeMax > max || rangeMin > rangeMax {
			return fmt.Errorf("range %d-%d out of bounds [%d,%d]", rangeMin, rangeMax, min, max)
		}
	} else {
		val, err := strconv.Atoi(part)
		if err != nil {
			return fmt.Errorf("invalid value %q", part)
		}
		if val < min || val > max {
			return fmt.Errorf("value %d out of bounds [%d,%d]", val, min, max)
		}
		rangeMin = val
		rangeMax = val
	}

	for v := rangeMin; v <= rangeMax; v += step {
		fs.values[v] = true
	}

	return nil
}

// nextAfter returns the earliest time strictly after `from` that matches
// the cron expression. Returns the zero time if no match is found within
// approximately 5 years (safety bound).
func (c *cronExpr) nextAfter(from time.Time) time.Time {
	// Start from the next minute boundary
	t := from.Truncate(time.Minute).Add(time.Minute)

	// Safety limit: 5 years from start
	deadline := from.AddDate(5, 0, 0)

	for t.Before(deadline) {
		// Check month
		if !c.month.match(int(t.Month())) {
			t = t.AddDate(0, 1, -t.Day()+1).Truncate(time.Hour).Add(-time.Duration(t.Hour()) * time.Hour)
			continue
		}

		// Check day (OR logic when both dom and dow are constrained)
		dayMatch := c.matchDay(t)
		if !dayMatch {
			t = t.AddDate(0, 0, 1).Truncate(time.Hour).Add(-time.Duration(t.Hour()) * time.Hour)
			continue
		}

		// Check hour
		if !c.hour.match(t.Hour()) {
			t = t.Add(time.Duration(60-t.Minute()) * time.Minute)
			continue
		}

		// Check minute
		if !c.minute.match(t.Minute()) {
			t = t.Add(time.Minute)
			continue
		}

		return t
	}

	return time.Time{} // no match found
}

// matchDay returns true if the day matches the cron expression,
// applying OR logic when both dom and dow are non-wildcard.
func (c *cronExpr) matchDay(t time.Time) bool {
	domMatch := c.dom.match(t.Day())
	dowMatch := c.dow.match(int(t.Weekday()))

	// Standard cron: if both dom and dow are constrained, use OR.
	// If only one is constrained, that one must match.
	if !c.dom.wild && !c.dow.wild {
		return domMatch || dowMatch
	}
	if c.dom.wild && c.dow.wild {
		return true
	}
	if c.dom.wild {
		return dowMatch
	}
	return domMatch
}

func (fs *fieldSet) match(v int) bool {
	if fs.wild || len(fs.values) == 0 {
		return true
	}
	return fs.values[v]
}

// isValidCronExpr checks whether a string is a valid 5-field cron expression.
func isValidCronExpr(expr string) bool {
	_, err := parseCronExpr(expr)
	return err == nil
}

// cronNextRun calculates the next run time for a cron expression after `from`.
// Returns the next run time and true on success, or zero time and false on failure.
func cronNextRun(expr string, from time.Time) (time.Time, bool) {
	c, err := parseCronExpr(expr)
	if err != nil {
		return time.Time{}, false
	}
	next := c.nextAfter(from)
	if next.IsZero() {
		return time.Time{}, false
	}
	return next, true
}
