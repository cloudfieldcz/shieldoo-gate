package manifest

import (
	"fmt"
	"math"
	"slices"
	"strings"
)

// CVSS v4.0 scoring, ported from the FIRST reference calculator
// (github.com/FIRSTdotorg/cvss-v4-calculator, cvss_score.js) via the Red Hat
// reference implementation. The score is the macro-vector lookup value minus the
// mean normalized severity distance to the highest-severity vector of that macro
// vector (CVSS v4.0 specification, section 8.2).

// cvss4Allowed lists every valid metric and value (CVSS v4.0 specification,
// sections 2-5). Values are whole tokens: the supplemental Provider Urgency (U)
// uses multi-character values (Clear, Green, Amber, Red). Supplemental metrics
// (S, AU, R, V, RE, U) are validated but never affect the score.
var cvss4Allowed = map[string][]string{
	"AV": {"N", "A", "L", "P"}, "AC": {"L", "H"}, "AT": {"N", "P"}, "PR": {"N", "L", "H"}, "UI": {"N", "P", "A"},
	"VC": {"H", "L", "N"}, "VI": {"H", "L", "N"}, "VA": {"H", "L", "N"},
	"SC": {"H", "L", "N"}, "SI": {"H", "L", "N"}, "SA": {"H", "L", "N"},
	"E":  {"X", "A", "P", "U"},
	"CR": {"X", "H", "M", "L"}, "IR": {"X", "H", "M", "L"}, "AR": {"X", "H", "M", "L"},
	"MAV": {"X", "N", "A", "L", "P"}, "MAC": {"X", "L", "H"}, "MAT": {"X", "N", "P"},
	"MPR": {"X", "N", "L", "H"}, "MUI": {"X", "N", "P", "A"},
	"MVC": {"X", "H", "L", "N"}, "MVI": {"X", "H", "L", "N"}, "MVA": {"X", "H", "L", "N"},
	"MSC": {"X", "H", "L", "N"}, "MSI": {"X", "S", "H", "L", "N"}, "MSA": {"X", "S", "H", "L", "N"},
	"S":  {"X", "N", "P"},
	"AU": {"X", "N", "Y"},
	"R":  {"X", "A", "U", "I"},
	"V":  {"X", "D", "C"},
	"RE": {"X", "L", "M", "H"},
	"U":  {"X", "Clear", "Green", "Amber", "Red"},
}

var cvss4Mandatory = []string{"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"}

// cvss4 holds a parsed vector and resolves effective metric values.
type cvss4 map[string]string

// m returns the effective value of a base metric: the modified (environmental)
// value when set, otherwise the base value, with the spec defaults for E and the
// security requirements.
func (c cvss4) m(metric string) string {
	sel := c[metric]
	switch metric {
	case "E":
		if sel == "" || sel == "X" {
			return "A"
		}
		return sel
	case "CR", "IR", "AR":
		if sel == "" || sel == "X" {
			return "H"
		}
		return sel
	}
	if mod, ok := c["M"+metric]; ok && mod != "X" {
		return mod
	}
	return sel
}

func cvss4Parse(vector string) (cvss4, error) {
	metrics, err := parseCVSSMetrics(vector)
	if err != nil {
		return nil, err
	}
	for k, v := range metrics {
		if !slices.Contains(cvss4Allowed[k], v) {
			return nil, fmt.Errorf("cvss: invalid metric %s:%s in %q", k, v, vector)
		}
	}
	for _, k := range cvss4Mandatory {
		if _, ok := metrics[k]; !ok {
			return nil, fmt.Errorf("cvss: missing base metric %s in %q", k, vector)
		}
	}
	return cvss4(metrics), nil
}

// macroVector computes the EQ1..EQ6 equivalence classes (specification, section 8.1).
func (c cvss4) macroVector() [6]int {
	m := c.m
	var eq [6]int

	switch {
	case m("AV") == "N" && m("PR") == "N" && m("UI") == "N":
		eq[0] = 0
	case (m("AV") == "N" || m("PR") == "N" || m("UI") == "N") && m("AV") != "P":
		eq[0] = 1
	default:
		eq[0] = 2
	}

	if m("AC") == "L" && m("AT") == "N" {
		eq[1] = 0
	} else {
		eq[1] = 1
	}

	switch {
	case m("VC") == "H" && m("VI") == "H":
		eq[2] = 0
	case m("VC") == "H" || m("VI") == "H" || m("VA") == "H":
		eq[2] = 1
	default:
		eq[2] = 2
	}

	switch {
	case m("MSI") == "S" || m("MSA") == "S":
		eq[3] = 0
	case m("SC") == "H" || m("SI") == "H" || m("SA") == "H":
		eq[3] = 1
	default:
		eq[3] = 2
	}

	switch m("E") {
	case "A":
		eq[4] = 0
	case "P":
		eq[4] = 1
	default:
		eq[4] = 2
	}

	if (m("CR") == "H" && m("VC") == "H") || (m("IR") == "H" && m("VI") == "H") || (m("AR") == "H" && m("VA") == "H") {
		eq[5] = 0
	} else {
		eq[5] = 1
	}
	return eq
}

func macroKey(eq [6]int) string {
	var b strings.Builder
	for _, v := range eq {
		b.WriteByte(byte('0' + v))
	}
	return b.String()
}

// cvss4MaxComposed lists, per equivalence class, the highest-severity metric values.
var cvss4MaxComposed = struct {
	eq1, eq2, eq4, eq5 map[int][]string
	eq3eq6             map[int]map[int][]string
}{
	eq1: map[int][]string{
		0: {"AV:N/PR:N/UI:N/"},
		1: {"AV:A/PR:N/UI:N/", "AV:N/PR:L/UI:N/", "AV:N/PR:N/UI:P/"},
		2: {"AV:P/PR:N/UI:N/", "AV:A/PR:L/UI:P/"},
	},
	eq2: map[int][]string{
		0: {"AC:L/AT:N/"},
		1: {"AC:H/AT:N/", "AC:L/AT:P/"},
	},
	eq3eq6: map[int]map[int][]string{
		0: {
			0: {"VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/"},
			1: {"VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/", "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/"},
		},
		1: {
			0: {"VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/", "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/"},
			1: {
				"VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/", "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/",
				"VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/", "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/",
				"VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/",
			},
		},
		2: {
			1: {"VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/"},
		},
	},
	eq4: map[int][]string{
		0: {"SC:H/SI:S/SA:S/"},
		1: {"SC:H/SI:H/SA:H/"},
		2: {"SC:L/SI:L/SA:L/"},
	},
	eq5: map[int][]string{
		0: {"E:A/"},
		1: {"E:P/"},
		2: {"E:U/"},
	},
}

// cvss4MaxSeverity is the depth (in 0.1 steps) of each equivalence class.
var (
	cvss4MaxSeverityEQ1    = map[int]float64{0: 1, 1: 4, 2: 5}
	cvss4MaxSeverityEQ2    = map[int]float64{0: 1, 1: 2}
	cvss4MaxSeverityEQ3EQ6 = map[int]map[int]float64{0: {0: 7, 1: 6}, 1: {0: 8, 1: 8}, 2: {1: 10}}
	cvss4MaxSeverityEQ4    = map[int]float64{0: 6, 1: 5, 2: 4}
)

// cvss4Levels are the per-metric severity levels used for distances.
var cvss4Levels = map[string]map[string]float64{
	"AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3},
	"PR": {"N": 0.0, "L": 0.1, "H": 0.2},
	"UI": {"N": 0.0, "P": 0.1, "A": 0.2},
	"AC": {"L": 0.0, "H": 0.1},
	"AT": {"N": 0.0, "P": 0.1},
	"VC": {"H": 0.0, "L": 0.1, "N": 0.2},
	"VI": {"H": 0.0, "L": 0.1, "N": 0.2},
	"VA": {"H": 0.0, "L": 0.1, "N": 0.2},
	"SC": {"H": 0.1, "L": 0.2, "N": 0.3},
	"SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
	"SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
	"CR": {"H": 0.0, "M": 0.1, "L": 0.2},
	"IR": {"H": 0.0, "M": 0.1, "L": 0.2},
	"AR": {"H": 0.0, "M": 0.1, "L": 0.2},
}

var cvss4DistanceMetrics = []string{"AV", "PR", "UI", "AC", "AT", "VC", "VI", "VA", "SC", "SI", "SA", "CR", "IR", "AR"}

// cvss4Score computes the CVSS v4.0 score of a vector.
func cvss4Score(vector string) (float64, error) {
	c, err := cvss4Parse(vector)
	if err != nil {
		return 0, err
	}
	allNone := true
	for _, k := range []string{"VC", "VI", "VA", "SC", "SI", "SA"} {
		if c.m(k) != "N" {
			allNone = false
			break
		}
	}
	if allNone {
		return 0, nil
	}

	eq := c.macroVector()
	value, ok := cvss4Lookup[macroKey(eq)]
	if !ok {
		return 0, fmt.Errorf("cvss: no lookup value for macro vector %s of %q", macroKey(eq), vector)
	}

	lower := func(idx ...int) (float64, bool) {
		next := eq
		for _, i := range idx {
			next[i]++
		}
		v, ok := cvss4Lookup[macroKey(next)]
		return v, ok
	}
	scoreEQ1, okEQ1 := lower(0)
	scoreEQ2, okEQ2 := lower(1)
	var scoreEQ3EQ6 float64
	var okEQ3EQ6 bool
	switch {
	case eq[2] == 0 && eq[5] == 0:
		left, okL := lower(5)
		right, okR := lower(2)
		switch {
		case okL && okR:
			scoreEQ3EQ6, okEQ3EQ6 = math.Max(left, right), true
		case okL:
			scoreEQ3EQ6, okEQ3EQ6 = left, true
		case okR:
			scoreEQ3EQ6, okEQ3EQ6 = right, true
		}
	case eq[2] == 1 && eq[5] == 0:
		scoreEQ3EQ6, okEQ3EQ6 = lower(5)
	case eq[2] == 2 && eq[5] == 0:
		scoreEQ3EQ6, okEQ3EQ6 = lower(2, 5)
	default: // eq6 == 1
		scoreEQ3EQ6, okEQ3EQ6 = lower(2)
	}
	scoreEQ4, okEQ4 := lower(3)
	scoreEQ5, okEQ5 := lower(4)

	// Find the first highest-severity vector of this macro vector that the
	// current vector does not exceed in any metric; distances are measured to it.
	var dist map[string]float64
	mc := cvss4MaxComposed
	for _, e1 := range mc.eq1[eq[0]] {
		for _, e2 := range mc.eq2[eq[1]] {
			for _, e36 := range mc.eq3eq6[eq[2]][eq[5]] {
				for _, e4 := range mc.eq4[eq[3]] {
					for _, e5 := range mc.eq5[eq[4]] {
						maxVec := parseMaxVector(e1 + e2 + e36 + e4 + e5)
						d := make(map[string]float64, len(cvss4DistanceMetrics))
						negative := false
						for _, k := range cvss4DistanceMetrics {
							d[k] = cvss4Levels[k][c.m(k)] - cvss4Levels[k][maxVec[k]]
							if d[k] < 0 {
								negative = true
							}
						}
						dist = d // the reference keeps the last candidate when none fits
						if !negative {
							goto found
						}
					}
				}
			}
		}
	}
found:
	const step = 0.1
	curEQ1 := dist["AV"] + dist["PR"] + dist["UI"]
	curEQ2 := dist["AC"] + dist["AT"]
	curEQ3EQ6 := dist["VC"] + dist["VI"] + dist["VA"] + dist["CR"] + dist["IR"] + dist["AR"]
	curEQ4 := dist["SC"] + dist["SI"] + dist["SA"]

	n := 0
	sum := 0.0
	add := func(lowerScore float64, ok bool, current, maxSeverity float64) {
		if !ok {
			return
		}
		available := value - lowerScore
		if available < 0 {
			return
		}
		n++
		sum += available * (current / (maxSeverity * step))
	}
	add(scoreEQ1, okEQ1, curEQ1, cvss4MaxSeverityEQ1[eq[0]])
	add(scoreEQ2, okEQ2, curEQ2, cvss4MaxSeverityEQ2[eq[1]])
	add(scoreEQ3EQ6, okEQ3EQ6, curEQ3EQ6, cvss4MaxSeverityEQ3EQ6[eq[2]][eq[5]])
	add(scoreEQ4, okEQ4, curEQ4, cvss4MaxSeverityEQ4[eq[3]])
	if okEQ5 && value-scoreEQ5 >= 0 {
		n++ // EQ5 has no intra-class distance; it only counts towards the mean
	}
	if n > 0 {
		value -= sum / float64(n)
	}
	value = math.Min(math.Max(value, 0), 10)
	return roundHalfUp1(value), nil
}

// parseMaxVector turns "AV:N/PR:N/..." into a metric map.
func parseMaxVector(s string) map[string]string {
	out := make(map[string]string, 15)
	for _, p := range strings.Split(strings.TrimSuffix(s, "/"), "/") {
		k, v, _ := strings.Cut(p, ":")
		out[k] = v
	}
	return out
}

// roundHalfUp1 rounds to one decimal, half away from zero, with the reference
// implementation's epsilon guarding against float error (8.6-7.15 = 1.4499...).
func roundHalfUp1(x float64) float64 {
	return math.Floor((x+1e-6)*10+0.5) / 10
}

// cvss4Lookup maps a macro vector (EQ1..EQ6) to its score (specification, section 8.2).
var cvss4Lookup = map[string]float64{
	"000000": 10.0, "000001": 9.9, "000010": 9.8, "000011": 9.5, "000020": 9.5, "000021": 9.2,
	"000100": 10.0, "000101": 9.6, "000110": 9.3, "000111": 8.7, "000120": 9.1, "000121": 8.1,
	"000200": 9.3, "000201": 9.0, "000210": 8.9, "000211": 8.0, "000220": 8.1, "000221": 6.8,
	"001000": 9.8, "001001": 9.5, "001010": 9.5, "001011": 9.2, "001020": 9.0, "001021": 8.4,
	"001100": 9.3, "001101": 9.2, "001110": 8.9, "001111": 8.1, "001120": 8.1, "001121": 6.5,
	"001200": 8.8, "001201": 8.0, "001210": 7.8, "001211": 7.0, "001220": 6.9, "001221": 4.8,
	"002001": 9.2, "002011": 8.2, "002021": 7.2, "002101": 7.9, "002111": 6.9, "002121": 5.0,
	"002201": 6.9, "002211": 5.5, "002221": 2.7, "010000": 9.9, "010001": 9.7, "010010": 9.5,
	"010011": 9.2, "010020": 9.2, "010021": 8.5, "010100": 9.5, "010101": 9.1, "010110": 9.0,
	"010111": 8.3, "010120": 8.4, "010121": 7.1, "010200": 9.2, "010201": 8.1, "010210": 8.2,
	"010211": 7.1, "010220": 7.2, "010221": 5.3, "011000": 9.5, "011001": 9.3, "011010": 9.2,
	"011011": 8.5, "011020": 8.5, "011021": 7.3, "011100": 9.2, "011101": 8.2, "011110": 8.0,
	"011111": 7.2, "011120": 7.0, "011121": 5.9, "011200": 8.4, "011201": 7.0, "011210": 7.1,
	"011211": 5.2, "011220": 5.0, "011221": 3.0, "012001": 8.6, "012011": 7.5, "012021": 5.2,
	"012101": 7.1, "012111": 5.2, "012121": 2.9, "012201": 6.3, "012211": 2.9, "012221": 1.7,
	"100000": 9.8, "100001": 9.5, "100010": 9.4, "100011": 8.7, "100020": 9.1, "100021": 8.1,
	"100100": 9.4, "100101": 8.9, "100110": 8.6, "100111": 7.4, "100120": 7.7, "100121": 6.4,
	"100200": 8.7, "100201": 7.5, "100210": 7.4, "100211": 6.3, "100220": 6.3, "100221": 4.9,
	"101000": 9.4, "101001": 8.9, "101010": 8.8, "101011": 7.7, "101020": 7.6, "101021": 6.7,
	"101100": 8.6, "101101": 7.6, "101110": 7.4, "101111": 5.8, "101120": 5.9, "101121": 5.0,
	"101200": 7.2, "101201": 5.7, "101210": 5.7, "101211": 5.2, "101220": 5.2, "101221": 2.5,
	"102001": 8.3, "102011": 7.0, "102021": 5.4, "102101": 6.5, "102111": 5.8, "102121": 2.6,
	"102201": 5.3, "102211": 2.1, "102221": 1.3, "110000": 9.5, "110001": 9.0, "110010": 8.8,
	"110011": 7.6, "110020": 7.6, "110021": 7.0, "110100": 9.0, "110101": 7.7, "110110": 7.5,
	"110111": 6.2, "110120": 6.1, "110121": 5.3, "110200": 7.7, "110201": 6.6, "110210": 6.8,
	"110211": 5.9, "110220": 5.2, "110221": 3.0, "111000": 8.9, "111001": 7.8, "111010": 7.6,
	"111011": 6.7, "111020": 6.2, "111021": 5.8, "111100": 7.4, "111101": 5.9, "111110": 5.7,
	"111111": 5.7, "111120": 4.7, "111121": 2.3, "111200": 6.1, "111201": 5.2, "111210": 5.7,
	"111211": 2.9, "111220": 2.4, "111221": 1.6, "112001": 7.1, "112011": 5.9, "112021": 3.0,
	"112101": 5.8, "112111": 2.6, "112121": 1.5, "112201": 2.3, "112211": 1.3, "112221": 0.6,
	"200000": 9.3, "200001": 8.7, "200010": 8.6, "200011": 7.2, "200020": 7.5, "200021": 5.8,
	"200100": 8.6, "200101": 7.4, "200110": 7.4, "200111": 6.1, "200120": 5.6, "200121": 3.4,
	"200200": 7.0, "200201": 5.4, "200210": 5.2, "200211": 4.0, "200220": 4.0, "200221": 2.2,
	"201000": 8.5, "201001": 7.5, "201010": 7.4, "201011": 5.5, "201020": 6.2, "201021": 5.1,
	"201100": 7.2, "201101": 5.7, "201110": 5.5, "201111": 4.1, "201120": 4.6, "201121": 1.9,
	"201200": 5.3, "201201": 3.6, "201210": 3.4, "201211": 1.9, "201220": 1.9, "201221": 0.8,
	"202001": 6.4, "202011": 5.1, "202021": 2.0, "202101": 4.7, "202111": 2.1, "202121": 1.1,
	"202201": 2.4, "202211": 0.9, "202221": 0.4, "210000": 8.8, "210001": 7.5, "210010": 7.3,
	"210011": 5.3, "210020": 6.0, "210021": 5.0, "210100": 7.3, "210101": 5.5, "210110": 5.9,
	"210111": 4.0, "210120": 4.1, "210121": 2.0, "210200": 5.4, "210201": 4.3, "210210": 4.5,
	"210211": 2.2, "210220": 2.0, "210221": 1.1, "211000": 7.5, "211001": 5.5, "211010": 5.8,
	"211011": 4.5, "211020": 4.0, "211021": 2.1, "211100": 6.1, "211101": 5.1, "211110": 4.8,
	"211111": 1.8, "211120": 2.0, "211121": 0.9, "211200": 4.6, "211201": 1.8, "211210": 1.7,
	"211211": 0.7, "211220": 0.8, "211221": 0.2, "212001": 5.3, "212011": 2.4, "212021": 1.4,
	"212101": 2.4, "212111": 1.2, "212121": 0.5, "212201": 1.0, "212211": 0.3, "212221": 0.1,
}
