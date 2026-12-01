// Package money provides immutable fixed-point monetary values and decimal
// betting exchange odds backed by arbitrary-precision decimals.
package money

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/shopspring/decimal"
)

// Currency represents an uppercase 3-to-5 character ASCII currency code.
type Currency string

const (
	// CurrencyUSD is the United States Dollar currency code.
	CurrencyUSD Currency = "USD"
	// CurrencySGD is the Singapore Dollar currency code.
	CurrencySGD Currency = "SGD"
	// CurrencyUSDT is the Tether USD stablecoin currency code.
	CurrencyUSDT Currency = "USDT"
	// CurrencyEUR is the Euro currency code.
	CurrencyEUR Currency = "EUR"
)

// Valid reports whether c consists of 3 to 5 uppercase ASCII letters.
func (c Currency) Valid() bool {
	if len(c) < 3 || len(c) > 5 {
		return false
	}
	for i := range len(c) {
		if c[i] < 'A' || c[i] > 'Z' {
			return false
		}
	}
	return true
}

var (
	// ErrCurrencyMismatch is returned when an operation combines Money values
	// with different currencies.
	ErrCurrencyMismatch = errors.New("money: currency mismatch")
	// ErrInvalidCurrency is returned when a Currency code fails validation.
	ErrInvalidCurrency = errors.New("money: invalid currency")
	// ErrInvalidAmount is returned when an amount string or scale is malformed.
	ErrInvalidAmount = errors.New("money: invalid amount")
	// ErrNegativeAmount is returned when a non-negative amount is required.
	ErrNegativeAmount = errors.New("money: negative amount")
	// ErrInvalidOdds is returned when odds fall outside the valid decimal range or scale.
	ErrInvalidOdds = errors.New("money: invalid odds")
	// ErrDivisionByZero is returned when dividing Money by zero.
	ErrDivisionByZero = errors.New("money: division by zero")
)

// Money is an immutable fixed-point monetary amount paired with its Currency.
type Money struct {
	amount   decimal.Decimal
	currency Currency
}

// New constructs a Money value from an exact decimal amount and Currency.
func New(amount decimal.Decimal, currency Currency) (Money, error) {
	if !currency.Valid() {
		return Money{}, fmt.Errorf("%w: %q", ErrInvalidCurrency, currency)
	}
	return Money{amount: amount, currency: currency}, nil
}

// FromString parses a decimal string into a Money value in currency.
func FromString(amount string, currency Currency) (Money, error) {
	if !currency.Valid() {
		return Money{}, fmt.Errorf("%w: %q", ErrInvalidCurrency, currency)
	}
	dec, err := decimal.NewFromString(amount)
	if err != nil {
		return Money{}, fmt.Errorf("%w: %w", ErrInvalidAmount, err)
	}
	return Money{amount: dec, currency: currency}, nil
}

// MustFromString parses amount and panics if the amount or currency is invalid.
func MustFromString(amount string, currency Currency) Money {
	m, err := FromString(amount, currency)
	if err != nil {
		panic(err)
	}
	return m
}

// Zero returns a zero-valued Money in the given Currency.
func Zero(currency Currency) (Money, error) {
	if !currency.Valid() {
		return Money{}, fmt.Errorf("%w: %q", ErrInvalidCurrency, currency)
	}
	return Money{amount: decimal.Zero, currency: currency}, nil
}

// FromMinorUnits constructs a Money value from integer minor units and decimal
// scale (for example, 1050 with scale 2 yields 10.50).
func FromMinorUnits(minor int64, scale int32, currency Currency) (Money, error) {
	if !currency.Valid() {
		return Money{}, fmt.Errorf("%w: %q", ErrInvalidCurrency, currency)
	}
	if scale < 0 {
		return Money{}, fmt.Errorf("%w: negative scale %d", ErrInvalidAmount, scale)
	}
	return Money{amount: decimal.New(minor, -scale), currency: currency}, nil
}

// Amount returns the underlying exact decimal value.
func (m Money) Amount() decimal.Decimal { return m.amount }

// Currency returns the Money's currency code.
func (m Money) Currency() Currency { return m.currency }

// IsZero reports whether the monetary amount equals zero.
func (m Money) IsZero() bool { return m.amount.IsZero() }

// IsPositive reports whether the monetary amount is strictly greater than zero.
func (m Money) IsPositive() bool { return m.amount.IsPositive() }

// IsNegative reports whether the monetary amount is strictly less than zero.
func (m Money) IsNegative() bool { return m.amount.IsNegative() }

// Add returns m + other if both values share the same valid Currency.
func (m Money) Add(other Money) (Money, error) {
	if err := checkSameCurrency(m, other); err != nil {
		return Money{}, err
	}
	return Money{amount: m.amount.Add(other.amount), currency: m.currency}, nil
}

// Sub returns m - other if both values share the same valid Currency.
func (m Money) Sub(other Money) (Money, error) {
	if err := checkSameCurrency(m, other); err != nil {
		return Money{}, err
	}
	return Money{amount: m.amount.Sub(other.amount), currency: m.currency}, nil
}

// Mul returns m multiplied by factor, preserving Currency.
func (m Money) Mul(factor decimal.Decimal) Money {
	return Money{amount: m.amount.Mul(factor), currency: m.currency}
}

// Div returns m divided by divisor, returning ErrDivisionByZero if divisor is zero.
func (m Money) Div(divisor decimal.Decimal) (Money, error) {
	if divisor.IsZero() {
		return Money{}, ErrDivisionByZero
	}
	return Money{amount: m.amount.Div(divisor), currency: m.currency}, nil
}

// Neg returns -m, preserving Currency.
func (m Money) Neg() Money {
	return Money{amount: m.amount.Neg(), currency: m.currency}
}

// Abs returns |m|, preserving Currency.
func (m Money) Abs() Money {
	return Money{amount: m.amount.Abs(), currency: m.currency}
}

// Round returns m rounded half-up to the specified number of decimal places.
func (m Money) Round(places int32) Money {
	return Money{amount: m.amount.Round(places), currency: m.currency}
}

// Cmp compares m and other (-1 if m < other, 0 if equal, +1 if m > other).
func (m Money) Cmp(other Money) (int, error) {
	if err := checkSameCurrency(m, other); err != nil {
		return 0, err
	}
	return m.amount.Cmp(other.amount), nil
}

// Equal reports whether m and other have the same currency and numerically equal amount.
func (m Money) Equal(other Money) bool {
	return m.currency == other.currency && m.amount.Equal(other.amount)
}

// String formats Money as "<amount> <currency>".
func (m Money) String() string {
	if m.currency == "" {
		return m.amount.String()
	}
	return m.amount.String() + " " + string(m.currency)
}

type moneyJSON struct {
	Amount   string   `json:"amount"`
	Currency Currency `json:"currency"`
}

// MarshalJSON encodes Money as {"amount":"...","currency":"..."}.
func (m Money) MarshalJSON() ([]byte, error) {
	if !m.currency.Valid() {
		return nil, fmt.Errorf("%w: %q", ErrInvalidCurrency, m.currency)
	}
	return json.Marshal(moneyJSON{
		Amount:   m.amount.String(),
		Currency: m.currency,
	})
}

// UnmarshalJSON decodes Money from {"amount":"...","currency":"..."}.
func (m *Money) UnmarshalJSON(data []byte) error {
	var raw struct {
		Amount   *string  `json:"amount"`
		Currency Currency `json:"currency"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidAmount, err)
	}
	if raw.Amount == nil {
		return fmt.Errorf("%w: missing amount", ErrInvalidAmount)
	}
	parsed, err := FromString(*raw.Amount, raw.Currency)
	if err != nil {
		return err
	}
	*m = parsed
	return nil
}

func checkSameCurrency(a, b Money) error {
	if !a.currency.Valid() {
		return fmt.Errorf("%w: %q", ErrInvalidCurrency, a.currency)
	}
	if !b.currency.Valid() {
		return fmt.Errorf("%w: %q", ErrInvalidCurrency, b.currency)
	}
	if a.currency != b.currency {
		return fmt.Errorf("%w: %s vs %s", ErrCurrencyMismatch, a.currency, b.currency)
	}
	return nil
}
