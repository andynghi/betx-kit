package money

import (
	"encoding/json"
	"fmt"

	"github.com/shopspring/decimal"
)

var (
	minOdds    = decimal.New(101, -2)
	maxOdds    = decimal.New(1000, 0)
	decimalOne = decimal.NewFromInt(1)
)

// Odds is an immutable decimal betting exchange price within [1.01, 1000.00]
// with at most 2 decimal places of precision.
type Odds struct {
	value decimal.Decimal
}

// NewOdds validates d and constructs an Odds value.
func NewOdds(d decimal.Decimal) (Odds, error) {
	if d.LessThan(minOdds) || d.GreaterThan(maxOdds) {
		return Odds{}, fmt.Errorf("%w: %s out of range [1.01, 1000.00]", ErrInvalidOdds, d.String())
	}
	if d.Exponent() < -2 {
		return Odds{}, fmt.Errorf("%w: %s exceeds max scale 2", ErrInvalidOdds, d.String())
	}
	return Odds{value: d}, nil
}

// OddsFromString parses a decimal string into a validated Odds value.
func OddsFromString(s string) (Odds, error) {
	d, err := decimal.NewFromString(s)
	if err != nil {
		return Odds{}, fmt.Errorf("%w: %w", ErrInvalidOdds, err)
	}
	return NewOdds(d)
}

// MustOdds parses s into Odds and panics if s is invalid.
func MustOdds(s string) Odds {
	o, err := OddsFromString(s)
	if err != nil {
		panic(err)
	}
	return o
}

// Decimal returns the underlying exact decimal representation of the odds.
func (o Odds) Decimal() decimal.Decimal {
	return o.value
}

// BackProfit returns the net profit earned by a winning back bet: stake * (odds - 1).
func (o Odds) BackProfit(stake Money) (Money, error) {
	if err := o.validateStake(stake); err != nil {
		return Money{}, err
	}
	return stake.Mul(o.value.Sub(decimalOne)), nil
}

// BackPayout returns the gross return of a winning back bet: stake * odds.
func (o Odds) BackPayout(stake Money) (Money, error) {
	if err := o.validateStake(stake); err != nil {
		return Money{}, err
	}
	return stake.Mul(o.value), nil
}

// LayLiability returns the maximum loss for a lay bet matching backerStake:
// backerStake * (odds - 1).
func (o Odds) LayLiability(backerStake Money) (Money, error) {
	if err := o.validateStake(backerStake); err != nil {
		return Money{}, err
	}
	return backerStake.Mul(o.value.Sub(decimalOne)), nil
}

// LayProfit returns the gross profit for a winning lay bet, which equals backerStake.
func (o Odds) LayProfit(backerStake Money) (Money, error) {
	if err := o.validateStake(backerStake); err != nil {
		return Money{}, err
	}
	return backerStake, nil
}

// ImpliedProbability returns 1 / odds as an exact decimal, or zero for an uninitialized Odds.
func (o Odds) ImpliedProbability() decimal.Decimal {
	if o.value.IsZero() {
		return decimal.Zero
	}
	return decimalOne.Div(o.value)
}

// String formats Odds with two fixed decimal places.
func (o Odds) String() string {
	return o.value.StringFixed(2)
}

// MarshalJSON encodes Odds as a fixed-precision decimal JSON string.
func (o Odds) MarshalJSON() ([]byte, error) {
	if err := o.validate(); err != nil {
		return nil, err
	}
	return json.Marshal(o.String())
}

// UnmarshalJSON decodes Odds from a JSON string or JSON number without floating-point conversion.
func (o *Odds) UnmarshalJSON(data []byte) error {
	var d decimal.Decimal
	if err := d.UnmarshalJSON(data); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidOdds, err)
	}
	parsed, err := NewOdds(d)
	if err != nil {
		return err
	}
	*o = parsed
	return nil
}

func (o Odds) validate() error {
	if o.value.LessThan(minOdds) || o.value.GreaterThan(maxOdds) || o.value.Exponent() < -2 {
		return fmt.Errorf("%w: %s", ErrInvalidOdds, o.value.String())
	}
	return nil
}

func (o Odds) validateStake(stake Money) error {
	if err := o.validate(); err != nil {
		return err
	}
	if !stake.currency.Valid() {
		return fmt.Errorf("%w: %q", ErrInvalidCurrency, stake.currency)
	}
	if stake.IsNegative() {
		return fmt.Errorf("%w: %s", ErrNegativeAmount, stake.String())
	}
	return nil
}
