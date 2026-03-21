package main

import (
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"sort"
	"time"
	"sync"
)

// AdvancedMLModel represents an advanced ML model interface
type AdvancedMLModel interface {
	Predict(features []float64) (bool, float64)
	PredictSequence(sequence [][]float64) (bool, float64)
	Train(features [][]float64, labels []bool)
	TrainSequence(sequences [][][]float64, labels []bool)
	GetFeatureImportance() []float64
	GetModelMetrics() map[string]float64
}

// SimpleMLModel represents a simple ML model interface (legacy compatibility)
type SimpleMLModel interface {
	Predict(features []float64) (bool, float64)
	Train(features [][]float64, labels []bool)
}

// Autoencoder for unsupervised anomaly detection
type Autoencoder struct {
	inputSize    int
	hiddenSize   int
	encodingWeights [][]float64
	decodingWeights [][]float64
	learningRate  float64
	epochs       int
	threshold    float64
	trained      bool
	mu           sync.RWMutex
}

// LSTMNetwork for sequence analysis
type LSTMNetwork struct {
	inputSize    int
	hiddenSize   int
	outputSize   int
	weights      map[string][][]float64
	biases       map[string][]float64
	learningRate float64
	trained      bool
	mu           sync.RWMutex
}

// EnsembleModel combines multiple models for better accuracy
type EnsembleModel struct {
	models    []AdvancedMLModel
	weights   []float64
	trained   bool
	mu        sync.RWMutex
}

// FeatureExtractor for advanced feature engineering
type FeatureExtractor struct {
	statisticalFeatures bool
	temporalFeatures    bool
	frequencyFeatures   bool
	mu                  sync.RWMutex
}

// IsolationForest simple implementation (legacy compatibility)
type IsolationForest struct {
	trees []IsolationTree
	trained bool
}

// IsolationTree represents a simple isolation tree
type IsolationTree struct {
	splitValue float64
	splitFeature int
	left *IsolationTree
	right *IsolationTree
	isLeaf bool
}

// KNN simple implementation
type SimpleKNN struct {
	features [][]float64
	labels []bool
	k int
}

func (knn *SimpleKNN) Predict(features []float64) (bool, float64) {
	if len(knn.features) == 0 {
		return false, 0.0
	}
	
	// Calculate distances
	distances := make([]float64, len(knn.features))
	for i, trainFeatures := range knn.features {
		dist := 0.0
		for j := range features {
			dist += math.Pow(features[j] - trainFeatures[j], 2)
		}
		distances[i] = math.Sqrt(dist)
	}
	
	// Find k nearest neighbors
	k := knn.k
	if k > len(distances) {
		k = len(distances)
	}
	
	// Count positive neighbors
	positiveCount := 0
	for i := 0; i < k; i++ {
		if knn.labels[i] {
			positiveCount++
		}
	}
	
	confidence := float64(positiveCount) / float64(k)
	return confidence > 0.5, confidence
}

func (knn *SimpleKNN) Train(features [][]float64, labels []bool) {
	knn.features = features
	knn.labels = labels
	knn.k = 3 // default k value
}

func (iforest *IsolationForest) Predict(features []float64) (bool, float64) {
	if !iforest.trained || len(iforest.trees) == 0 {
		return false, 0.0
	}
	
	// Simple anomaly detection based on feature variance
	variance := 0.0
	mean := 0.0
	for _, f := range features {
		mean += f
	}
	mean /= float64(len(features))
	
	for _, f := range features {
		variance += math.Pow(f-mean, 2)
	}
	variance /= float64(len(features))
	
	// Higher variance indicates potential anomaly
	anomalyScore := math.Min(variance/10.0, 1.0)
	return anomalyScore > 0.7, anomalyScore
}

func (iforest *IsolationForest) Train(features [][]float64, labels []bool) {
	// Simple training - just mark as trained
	iforest.trained = true
	iforest.trees = make([]IsolationTree, 10) // simple forest
}

// MLConfig represents machine learning configuration
type MLConfig struct {
	Enabled           bool          `json:"enabled"`
	ModelType         string        `json:"model_type"` // "isolation_forest", "knn"
	TrainingInterval  time.Duration `json:"training_interval"`
	FeatureWindow    int           `json:"feature_window"`
	AnomalyThreshold float64       `json:"anomaly_threshold"`
	MinTrainingSize  int           `json:"min_training_size"`
	ModelSavePath    string        `json:"model_save_path"`
}

// MLFeature represents a feature for ML model
type MLFeature struct {
	Name         string    `json:"name"`
	Value        float64   `json:"value"`
	Normalized   float64   `json:"normalized"`
	Weight       float64   `json:"weight"`
	Importance   float64   `json:"importance"`
	LastUpdated  time.Time `json:"last_updated"`
}

// MLObservation represents an observation for training
type MLObservation struct {
	Timestamp   time.Time    `json:"timestamp"`
	DeviceID    string       `json:"device_id"`
	ProcessName string       `json:"process_name"`
	Features   []MLFeature  `json:"features"`
	IsAnomaly  bool         `json:"is_anomaly"`
	AnomalyScore float64      `json:"anomaly_score"`
	Label       string       `json:"label"` // "normal", "malicious", "suspicious"
}

// MLDetectionMetrics represents ML detection metrics
type MLDetectionMetrics struct {
	LastAccuracy float64 `json:"last_accuracy"`
}

// MLPrediction represents a prediction result
type MLPrediction struct {
	Timestamp     time.Time `json:"timestamp"`
	DeviceID      string    `json:"device_id"`
	ProcessName   string    `json:"process_name"`
	Prediction   string    `json:"prediction"` // "normal", "anomaly"
	Confidence   float64   `json:"confidence"`
	AnomalyScore float64   `json:"anomaly_score"`
	Features     []MLFeature `json:"features"`
	Explainable  string    `json:"explainable"` // Explanation of prediction
}

// MLDetection handles machine learning-based detection
type MLDetection struct {
	config       MLConfig
	observations []MLObservation
	model        SimpleMLModel
	features     []string
	isTraining   bool
	isRunning    bool
	stopChan     chan bool
	metrics      MLDetectionMetrics
}

// NewMLDetection creates a new ML detection system
func NewMLDetection(config MLConfig) *MLDetection {
	return &MLDetection{
		config:       config,
		observations: make([]MLObservation, 0),
		features:     []string{"cpu_usage", "memory_usage", "network_connections", "file_operations", "command_length", "process_age"},
		isTraining:   false,
		isRunning:    false,
		stopChan:     make(chan bool),
	}
}

// Start begins ML detection
func (ml *MLDetection) Start() error {
	if ml.isRunning {
		return fmt.Errorf("ML detection is already running")
	}

	if !ml.config.Enabled {
		return fmt.Errorf("ML detection is disabled")
	}

	ml.isRunning = true

	// Load existing model if available
	if err := ml.loadModel(); err != nil {
		// Create new model if loading fails
		ml.createNewModel()
	}

	// Start training loop
	go ml.trainingLoop()

	return nil
}

// Stop stops ML detection
func (ml *MLDetection) Stop() {
	if !ml.isRunning {
		return
	}

	ml.isRunning = false
	ml.stopChan <- true

	// Save model before stopping
	ml.saveModel()
}

// ProcessObservation processes a new observation
func (ml *MLDetection) ProcessObservation(deviceID, processName string, features map[string]float64) (MLPrediction, error) {
	if !ml.isRunning {
		return MLPrediction{}, fmt.Errorf("ML detection is not running")
	}

	// Convert features to MLFeature array
	mlFeatures := ml.convertToMLFeatures(features)
	
	// Create observation
	observation := MLObservation{
		Timestamp:   time.Now(),
		DeviceID:    deviceID,
		ProcessName: processName,
		Features:   mlFeatures,
		IsAnomaly:  false,
		AnomalyScore: 0,
		Label:       "normal",
	}

	// Make prediction if model is available
	if ml.model != nil {
		prediction := ml.predict(mlFeatures)
		
		// Update observation with prediction
		observation.IsAnomaly = prediction.Prediction == "anomaly"
		observation.AnomalyScore = prediction.AnomalyScore
		observation.Label = prediction.Prediction

		// Store observation
		ml.observations = append(ml.observations, observation)

		return prediction, nil
	}

	// Store observation without prediction
	ml.observations = append(ml.observations, observation)

	return MLPrediction{}, fmt.Errorf("model not available for prediction")
}

// trainingLoop runs the training loop
func (ml *MLDetection) trainingLoop() {
	ticker := time.NewTicker(ml.config.TrainingInterval)
	defer ticker.Stop()

	for ml.isRunning {
		select {
		case <-ml.stopChan:
			return
		case <-ticker.C:
			ml.trainModel()
		}
	}
}

// trainModel trains the ML model
func (ml *MLDetection) trainModel() {
	if len(ml.observations) < ml.config.MinTrainingSize {
		return
	}

	ml.isTraining = true
	defer func() { ml.isTraining = false }()

	// Prepare training data
	instances, labels := ml.prepareTrainingData()

	// Create new model based on configuration
	var newModel SimpleMLModel

	switch ml.config.ModelType {
	case "knn":
		newModel = &SimpleKNN{}
	default: // isolation_forest
		newModel = &IsolationForest{}
	}

	// Train model
	newModel.Train(instances, labels)

	// Update model
	ml.model = newModel

	// Save model
	ml.saveModel()

	// Evaluate model
	ml.evaluateModel()
}

// prepareTrainingData prepares training data from observations
func (ml *MLDetection) prepareTrainingData() ([][]float64, []bool) {
	var instances [][]float64
	var labels []bool

	// Use sliding window of features
	for i := ml.config.FeatureWindow; i < len(ml.observations); i++ {
		featureVector := ml.extractFeatureVector(i)
		if len(featureVector) > 0 {
			instances = append(instances, featureVector)
			// Convert string label to bool (anomaly = true, normal = false)
			isAnomaly := ml.observations[i].Label == "anomaly"
			labels = append(labels, isAnomaly)
		}
	}

	return instances, labels
}

// extractFeatureVector extracts feature vector from observations
func (ml *MLDetection) extractFeatureVector(index int) []float64 {
	start := index - ml.config.FeatureWindow
	if start < 0 {
		start = 0
	}

	var featureVector []float64

	// Extract statistical features from window
	for i := start; i <= index && i < len(ml.observations); i++ {
		obs := ml.observations[i]
		for _, feature := range obs.Features {
			featureVector = append(featureVector, feature.Normalized)
		}
	}

	return featureVector
}

// predict makes prediction using current model
func (ml *MLDetection) predict(features []MLFeature) MLPrediction {
	if ml.model == nil {
		return MLPrediction{
			Timestamp: time.Now(),
			Prediction: "normal",
			Confidence: 0.0,
		}
	}

	// Convert features to instance
	featureVector := make([]float64, len(features))
	for i, feature := range features {
		featureVector[i] = feature.Normalized
	}

	// Make prediction
	isAnomaly, anomalyConfidence := ml.model.Predict(featureVector)
	
	var predictionStr string
	var confidence float64
	
	if isAnomaly {
		predictionStr = "anomaly"
	} else {
		predictionStr = "normal"
	}
	confidence = anomalyConfidence

	// Calculate anomaly score
	anomalyScore := ml.calculateAnomalyScore(features)

	return MLPrediction{
		Timestamp:     time.Now(),
		Prediction:   predictionStr,
		Confidence:   confidence,
		AnomalyScore: anomalyScore,
		Features:     features,
		Explainable:  ml.explainPrediction(features, predictionStr),
	}
}

// calculateConfidence calculates confidence score for prediction
func (ml *MLDetection) calculateConfidence(predictions []string) float64 {
	// Simplified confidence calculation
	// In a real implementation, use model-specific confidence scores
	if len(predictions) == 0 {
		return 0.0
	}

	// Higher confidence for consistent predictions
	uniquePredictions := make(map[string]int)
	for _, pred := range predictions {
		uniquePredictions[pred]++
	}

	maxCount := 0
	for _, count := range uniquePredictions {
		if count > maxCount {
			maxCount = count
		}
	}

	return float64(maxCount) / float64(len(predictions))
}

// calculateAnomalyScore calculates anomaly score for features
func (ml *MLDetection) calculateAnomalyScore(features []MLFeature) float64 {
	if len(features) == 0 {
		return 0.0
	}

	var score float64
	
	// Weighted anomaly score based on feature importance
	for _, feature := range features {
		score += feature.Value * feature.Weight * feature.Importance
	}

	// Normalize score
	score = score / float64(len(features))

	// Apply sigmoid function to get 0-1 range
	return 1.0 / (1.0 + math.Exp(-score))
}

// explainPrediction provides explanation for prediction
func (ml *MLDetection) explainPrediction(features []MLFeature, prediction string) string {
	if prediction == "anomaly" {
		var explanations []string
		
		for _, feature := range features {
			if feature.Value > 2.0 { // Threshold for anomaly
				explanations = append(explanations, 
					fmt.Sprintf("High %s (%.2f)", feature.Name, feature.Value))
			}
		}
		
		if len(explanations) > 0 {
			return fmt.Sprintf("Anomaly detected: %v", explanations)
		}
	}
	
	return "Normal behavior detected"
}

// convertToMLFeatures converts map to MLFeature array
func (ml *MLDetection) convertToMLFeatures(features map[string]float64) []MLFeature {
	var mlFeatures []MLFeature
	
	for name, value := range features {
		mlFeatures = append(mlFeatures, MLFeature{
			Name:        name,
			Value:       value,
			Normalized:  ml.normalizeFeature(name, value),
			Weight:      ml.getFeatureWeight(name),
			Importance:  ml.getFeatureImportance(name),
			LastUpdated: time.Now(),
		})
	}
	
	return mlFeatures
}

// normalizeFeature normalizes a feature value
func (ml *MLDetection) normalizeFeature(name string, value float64) float64 {
	// Simple min-max normalization
	// In a real implementation, use historical min/max values
	ranges := map[string]struct{min, max float64}{
		"cpu_usage":        {0, 100},
		"memory_usage":     {0, 100},
		"network_connections": {0, 1000},
		"file_operations":   {0, 100},
		"command_length":    {0, 1000},
		"process_age":      {0, 86400}, // 24 hours in seconds
	}
	
	if valueRange, exists := ranges[name]; exists {
		if valueRange.max-valueRange.min == 0 {
			return 0
		}
		return (value - valueRange.min) / (valueRange.max - valueRange.min)
	}
	
	return value
}

// getFeatureWeight returns weight for feature
func (ml *MLDetection) getFeatureWeight(name string) float64 {
	weights := map[string]float64{
		"cpu_usage":        0.3,
		"memory_usage":     0.25,
		"network_connections": 0.2,
		"file_operations":   0.15,
		"command_length":    0.05,
		"process_age":      0.05,
	}
	
	if weight, exists := weights[name]; exists {
		return weight
	}
	
	return 0.1
}

// getFeatureImportance returns importance for feature
func (ml *MLDetection) getFeatureImportance(name string) float64 {
	// Dynamic importance based on recent observations
	importance := 0.1
	
	for _, obs := range ml.observations {
		for _, feature := range obs.Features {
			if feature.Name == name && obs.IsAnomaly {
				importance += 0.1
			}
		}
	}
	
	return math.Min(importance, 1.0)
}

// createNewModel creates a new ML model
func (ml *MLDetection) createNewModel() {
	switch ml.config.ModelType {
	case "knn":
		ml.model = &SimpleKNN{}
	default: // isolation_forest
		ml.model = &IsolationForest{}
	}
}

// saveModel saves the current model
func (ml *MLDetection) saveModel() error {
	if ml.model == nil || ml.config.ModelSavePath == "" {
		return nil
	}

	// Serialize model
	_, err := json.Marshal(ml.model)
	if err != nil {
		return err
	}

	// Save to file (simplified - in production, use proper serialization)
	// This is a placeholder implementation
	return nil
}

// loadModel loads a saved model
func (ml *MLDetection) loadModel() error {
	if ml.config.ModelSavePath == "" {
		return fmt.Errorf("model save path not configured")
	}

	// Load model from file (simplified)
	// This is a placeholder implementation
	return nil
}

// evaluateModel evaluates model performance
func (ml *MLDetection) evaluateModel() {
	if len(ml.observations) < 100 {
		return
	}

	// Split data into training and testing sets
	trainSize := int(float64(len(ml.observations)) * 0.8)
	testObs := ml.observations[trainSize:]

	// Prepare test data
	var testInstances [][]float64
	var testLabels []bool

	for _, obs := range testObs {
		featureVector := make([]float64, len(obs.Features))
		for i, feature := range obs.Features {
			featureVector[i] = feature.Normalized
		}
		testInstances = append(testInstances, featureVector)
		// Convert string label to bool
		isAnomaly := obs.Label == "anomaly"
		testLabels = append(testLabels, isAnomaly)
	}

	// Make predictions
	var predictions []bool
	for _, instance := range testInstances {
		prediction, _ := ml.model.Predict(instance)
		predictions = append(predictions, prediction)
	}

	// Calculate accuracy
	correct := 0
	for i, predicted := range predictions {
		if predicted == testLabels[i] {
			correct++
		}
	}
	
	accuracy := float64(correct) / float64(len(testLabels))
	ml.metrics.LastAccuracy = accuracy
	
	fmt.Printf("Model evaluation completed. Accuracy: %.2f%%\n", accuracy*100)
}

// ==================== AUTOENCODER IMPLEMENTATION ====================

// NewAutoencoder creates a new autoencoder model
func NewAutoencoder(inputSize, hiddenSize int) *Autoencoder {
	return &Autoencoder{
		inputSize:  inputSize,
		hiddenSize: hiddenSize,
		encodingWeights: initializeMatrix(inputSize, hiddenSize),
		decodingWeights: initializeMatrix(hiddenSize, inputSize),
		learningRate: 0.01,
		epochs:       100,
		threshold:    0.1,
		trained:      false,
	}
}

// Train trains the autoencoder using backpropagation
func (ae *Autoencoder) Train(features [][]float64, labels []bool) {
	ae.mu.Lock()
	defer ae.mu.Unlock()
	
	for epoch := 0; epoch < ae.epochs; epoch++ {
		for _, feature := range features {
			// Forward pass - encode
			encoded := ae.encode(feature)
			
			// Forward pass - decode
			decoded := ae.decode(encoded)
			
			// Calculate reconstruction error
			error := ae.calculateReconstructionError(feature, decoded)
			
			// Backward pass - update weights
			ae.updateWeights(feature, encoded, decoded, error)
		}
	}
	
	// Calculate threshold based on training errors
	ae.calculateThreshold(features)
	ae.trained = true
}

// calculateReconstructionError calculates mean squared error
func (ae *Autoencoder) calculateReconstructionError(input, reconstructed []float64) float64 {
	error := 0.0
	for i := 0; i < len(input); i++ {
		error += math.Pow(input[i]-reconstructed[i], 2)
	}
	return error / float64(len(input))
}

// updateWeights updates weights using gradient descent
func (ae *Autoencoder) updateWeights(input, encoded, decoded []float64, error float64) {
	// Simplified weight update
	for i := 0; i < ae.inputSize; i++ {
		for j := 0; j < ae.hiddenSize; j++ {
			gradient := error * input[i] * encoded[j] * (1 - encoded[j])
			ae.encodingWeights[i][j] -= ae.learningRate * gradient
		}
	}
	
	for j := 0; j < ae.hiddenSize; j++ {
		for i := 0; i < ae.inputSize; i++ {
			gradient := error * encoded[j] * decoded[i] * (1 - decoded[i])
			ae.decodingWeights[j][i] -= ae.learningRate * gradient
		}
	}
}

// calculateThreshold determines anomaly threshold
func (ae *Autoencoder) calculateThreshold(features [][]float64) {
	errors := make([]float64, len(features))
	
	for i, feature := range features {
		encoded := ae.encode(feature)
		decoded := ae.decode(encoded)
		errors[i] = ae.calculateReconstructionError(feature, decoded)
	}
	
	// Set threshold as 95th percentile of errors
	sort.Float64s(errors)
	ae.threshold = errors[int(float64(len(errors))*0.95)]
}

// Predict predicts if the input is anomalous
func (ae *Autoencoder) Predict(features []float64) (bool, float64) {
	ae.mu.RLock()
	defer ae.mu.RUnlock()
	
	if !ae.trained {
		return false, 0.0
	}
	
	encoded := ae.encode(features)
	decoded := ae.decode(encoded)
	error := ae.calculateReconstructionError(features, decoded)
	
	anomalyScore := error
	isAnomaly := anomalyScore > ae.threshold
	
	return isAnomaly, anomalyScore
}

// PredictSequence predicts anomaly for sequence data
func (ae *Autoencoder) PredictSequence(sequence [][]float64) (bool, float64) {
	if len(sequence) == 0 {
		return false, 0.0
	}
	
	scores := make([]float64, len(sequence))
	for i, seq := range sequence {
		_, score := ae.Predict(seq)
		scores[i] = score
	}
	
	avgScore := average(scores)
	return avgScore > ae.threshold, avgScore
}

// encode performs the encoding step
func (ae *Autoencoder) encode(input []float64) []float64 {
	encoded := make([]float64, ae.hiddenSize)
	
	for j := 0; j < ae.hiddenSize; j++ {
		sum := 0.0
		for i := 0; i < ae.inputSize; i++ {
			sum += input[i] * ae.encodingWeights[i][j]
		}
		encoded[j] = sigmoid(sum)
	}
	
	return encoded
}

// decode performs the decoding step
func (ae *Autoencoder) decode(encoded []float64) []float64 {
	decoded := make([]float64, ae.inputSize)
	
	for i := 0; i < ae.inputSize; i++ {
		sum := 0.0
		for j := 0; j < ae.hiddenSize; j++ {
			sum += encoded[j] * ae.decodingWeights[j][i]
		}
		decoded[i] = sigmoid(sum)
	}
	
	return decoded
}

// ==================== LSTM NETWORK IMPLEMENTATION ====================

// NewLSTMNetwork creates a new LSTM network
func NewLSTMNetwork(inputSize, hiddenSize, outputSize int) *LSTMNetwork {
	return &LSTMNetwork{
		inputSize:    inputSize,
		hiddenSize:   hiddenSize,
		outputSize:   outputSize,
		weights:      initializeLSTMWeights(inputSize, hiddenSize),
		biases:       initializeLSTMBiases(hiddenSize),
		learningRate: 0.01,
		trained:      false,
	}
}

// Predict performs single prediction
func (lstm *LSTMNetwork) Predict(features []float64) (bool, float64) {
	// For single prediction, treat as sequence of length 1
	sequence := [][]float64{features}
	return lstm.PredictSequence(sequence)
}

// PredictSequence performs sequence prediction
func (lstm *LSTMNetwork) PredictSequence(sequence [][]float64) (bool, float64) {
	lstm.mu.RLock()
	defer lstm.mu.RUnlock()
	
	if !lstm.trained || len(sequence) == 0 {
		return false, 0.0
	}
	
	hidden := make([]float64, lstm.hiddenSize)
	cell := make([]float64, lstm.hiddenSize)
	
	// Process sequence
	for _, input := range sequence {
		hidden, cell = lstm.forwardPass(input, hidden, cell)
	}
	
	// Final prediction
	output := lstm.outputLayer(hidden)
	
	// Convert to binary prediction
	prediction := output[0] > 0.5
	confidence := output[0]
	
	return prediction, confidence
}

// Train trains the LSTM network
func (lstm *LSTMNetwork) Train(features [][]float64, labels []bool) {
	// Convert to sequences for LSTM
	sequences := make([][][]float64, len(features))
	for i, feature := range features {
		sequences[i] = [][]float64{feature}
	}
	
	lstm.TrainSequence(sequences, labels)
}

// TrainSequence trains LSTM on sequence data
func (lstm *LSTMNetwork) TrainSequence(sequences [][][]float64, labels []bool) {
	lstm.mu.Lock()
	defer lstm.mu.Unlock()
	
	for epoch := 0; epoch < 50; epoch++ {
		for i, sequence := range sequences {
			hidden := make([]float64, lstm.hiddenSize)
			cell := make([]float64, lstm.hiddenSize)
			
			// Forward pass
			for _, input := range sequence {
				hidden, cell = lstm.forwardPass(input, hidden, cell)
			}
			
			// Calculate loss and backward pass
			loss := lstm.calculateLoss(hidden, labels[i])
			lstm.backwardPass(sequence, loss)
		}
	}
	
	lstm.trained = true
}

// forwardPass performs LSTM forward pass
func (lstm *LSTMNetwork) forwardPass(input, hidden, cell []float64) ([]float64, []float64) {
	// Simplified LSTM forward pass
	newHidden := make([]float64, lstm.hiddenSize)
	newCell := make([]float64, lstm.hiddenSize)
	
	for i := 0; i < lstm.hiddenSize; i++ {
		// Forget gate
		forget := sigmoid(dotProduct(hidden, lstm.weights["forget_hidden"][i]) + 
			dotProduct(input, lstm.weights["forget_input"][i]) + lstm.biases["forget"][i])
		
		// Input gate
		inputGate := sigmoid(dotProduct(hidden, lstm.weights["input_hidden"][i]) + 
			dotProduct(input, lstm.weights["input_input"][i]) + lstm.biases["input"][i])
		
		// Candidate values
		candidate := tanh(dotProduct(hidden, lstm.weights["candidate_hidden"][i]) + 
			dotProduct(input, lstm.weights["candidate_input"][i]) + lstm.biases["candidate"][i])
		
		// Update cell state
		newCell[i] = forget * cell[i] + inputGate * candidate
		
		// Output gate
		outputGate := sigmoid(dotProduct(hidden, lstm.weights["output_hidden"][i]) + 
			dotProduct(input, lstm.weights["output_input"][i]) + lstm.biases["output"][i])
		
		// Update hidden state
		newHidden[i] = outputGate * tanh(newCell[i])
	}
	
	return newHidden, newCell
}

// outputLayer calculates final output
func (lstm *LSTMNetwork) outputLayer(hidden []float64) []float64 {
	output := make([]float64, lstm.outputSize)
	
	for i := 0; i < lstm.outputSize; i++ {
		sum := 0.0
		for j := 0; j < lstm.hiddenSize; j++ {
			sum += hidden[j] * lstm.weights["output"][j][i]
		}
		output[i] = sigmoid(sum)
	}
	
	return output
}

// calculateLoss calculates prediction loss
func (lstm *LSTMNetwork) calculateLoss(hidden []float64, label bool) float64 {
	output := lstm.outputLayer(hidden)
	target := 0.0
	if label {
		target = 1.0
	}
	
	return math.Pow(output[0]-target, 2)
}

// backwardPass performs backward pass (simplified)
func (lstm *LSTMNetwork) backwardPass(sequence [][]float64, loss float64) {
	// Simplified backward pass
	for key := range lstm.weights {
		for i := range lstm.weights[key] {
			for j := range lstm.weights[key][i] {
				lstm.weights[key][i][j] -= lstm.learningRate * loss * 0.01
			}
		}
	}
}

// GetFeatureImportance returns feature importance for LSTM
func (lstm *LSTMNetwork) GetFeatureImportance() []float64 {
	importance := make([]float64, lstm.inputSize)
	
	for i := 0; i < lstm.inputSize; i++ {
		// Calculate importance based on weight magnitudes
		sum := 0.0
		for _, weightMatrix := range lstm.weights {
			if len(weightMatrix) > i {
				for j := range weightMatrix[i] {
					sum += math.Abs(weightMatrix[i][j])
				}
			}
		}
		importance[i] = sum
	}
	
	return importance
}

// GetModelMetrics returns LSTM metrics
func (lstm *LSTMNetwork) GetModelMetrics() map[string]float64 {
	return map[string]float64{
		"input_size":  float64(lstm.inputSize),
		"hidden_size": float64(lstm.hiddenSize),
		"output_size": float64(lstm.outputSize),
		"learning_rate": lstm.learningRate,
	}
}

// ==================== ENSEMBLE MODEL IMPLEMENTATION ====================

// NewEnsembleModel creates a new ensemble model
func NewEnsembleModel() *EnsembleModel {
	return &EnsembleModel{
		models:  make([]AdvancedMLModel, 0),
		weights: make([]float64, 0),
		trained: false,
	}
}

// AddModel adds a model to the ensemble
func (em *EnsembleModel) AddModel(model AdvancedMLModel, weight float64) {
	em.mu.Lock()
	defer em.mu.Unlock()
	
	em.models = append(em.models, model)
	em.weights = append(em.weights, weight)
}

// Predict performs ensemble prediction
func (em *EnsembleModel) Predict(features []float64) (bool, float64) {
	em.mu.RLock()
	defer em.mu.RUnlock()
	
	if len(em.models) == 0 {
		return false, 0.0
	}
	
	var weightedScore float64
	var totalWeight float64
	
	for i, model := range em.models {
		prediction, confidence := model.Predict(features)
		if prediction {
			weightedScore += confidence * em.weights[i]
		}
		totalWeight += em.weights[i]
	}
	
	if totalWeight == 0 {
		return false, 0.0
	}
	
	avgScore := weightedScore / totalWeight
	return avgScore > 0.5, avgScore
}

// PredictSequence performs ensemble sequence prediction
func (em *EnsembleModel) PredictSequence(sequence [][]float64) (bool, float64) {
	em.mu.RLock()
	defer em.mu.RUnlock()
	
	if len(em.models) == 0 {
		return false, 0.0
	}
	
	var weightedScore float64
	var totalWeight float64
	
	for i, model := range em.models {
		prediction, confidence := model.PredictSequence(sequence)
		if prediction {
			weightedScore += confidence * em.weights[i]
		}
		totalWeight += em.weights[i]
	}
	
	if totalWeight == 0 {
		return false, 0.0
	}
	
	avgScore := weightedScore / totalWeight
	return avgScore > 0.5, avgScore
}

// Train trains all models in the ensemble
func (em *EnsembleModel) Train(features [][]float64, labels []bool) {
	em.mu.Lock()
	defer em.mu.Unlock()
	
	for _, model := range em.models {
		model.Train(features, labels)
	}
	
	em.trained = true
}

// TrainSequence trains all models on sequence data
func (em *EnsembleModel) TrainSequence(sequences [][][]float64, labels []bool) {
	em.mu.Lock()
	defer em.mu.Unlock()
	
	for _, model := range em.models {
		model.TrainSequence(sequences, labels)
	}
	
	em.trained = true
}

// GetFeatureImportance returns average feature importance
func (em *EnsembleModel) GetFeatureImportance() []float64 {
	em.mu.RLock()
	defer em.mu.RUnlock()
	
	if len(em.models) == 0 {
		return nil
	}
	
	// Get importance from first model as reference
	refImportance := em.models[0].GetFeatureImportance()
	if refImportance == nil {
		return nil
	}
	
	avgImportance := make([]float64, len(refImportance))
	
	for _, model := range em.models {
		importance := model.GetFeatureImportance()
		if importance != nil && len(importance) == len(avgImportance) {
			for i := range importance {
				avgImportance[i] += importance[i]
			}
		}
	}
	
	// Calculate average
	for i := range avgImportance {
		avgImportance[i] /= float64(len(em.models))
	}
	
	return avgImportance
}

// GetModelMetrics returns ensemble metrics
func (em *EnsembleModel) GetModelMetrics() map[string]float64 {
	em.mu.RLock()
	defer em.mu.RUnlock()
	
	metrics := map[string]float64{
		"num_models": float64(len(em.models)),
		"trained":     0.0,
	}
	
	if em.trained {
		metrics["trained"] = 1.0
	}
	
	return metrics
}

// ==================== UTILITY FUNCTIONS ====================

// initializeMatrix initializes a matrix with random values
func initializeMatrix(rows, cols int) [][]float64 {
	matrix := make([][]float64, rows)
	for i := range matrix {
		matrix[i] = make([]float64, cols)
		for j := range matrix[i] {
			matrix[i][j] = rand.Float64()*0.1 - 0.05 // Small random values
		}
	}
	return matrix
}

// initializeLSTMWeights initializes LSTM weight matrices
func initializeLSTMWeights(inputSize, hiddenSize int) map[string][][]float64 {
	weights := make(map[string][][]float64)
	
	// Input gate weights
	weights["input_input"] = initializeMatrix(inputSize, hiddenSize)
	weights["input_hidden"] = initializeMatrix(hiddenSize, hiddenSize)
	
	// Forget gate weights
	weights["forget_input"] = initializeMatrix(inputSize, hiddenSize)
	weights["forget_hidden"] = initializeMatrix(hiddenSize, hiddenSize)
	
	// Output gate weights
	weights["output_input"] = initializeMatrix(inputSize, hiddenSize)
	weights["output_hidden"] = initializeMatrix(hiddenSize, hiddenSize)
	
	// Candidate weights
	weights["candidate_input"] = initializeMatrix(inputSize, hiddenSize)
	weights["candidate_hidden"] = initializeMatrix(hiddenSize, hiddenSize)
	
	// Output layer weights
	weights["output"] = initializeMatrix(hiddenSize, 1)
	
	return weights
}

// initializeLSTMBiases initializes LSTM bias vectors
func initializeLSTMBiases(hiddenSize int) map[string][]float64 {
	biases := make(map[string][]float64)
	
	biases["input"] = make([]float64, hiddenSize)
	biases["forget"] = make([]float64, hiddenSize)
	biases["output"] = make([]float64, hiddenSize)
	biases["candidate"] = make([]float64, hiddenSize)
	
	return biases
}

// sigmoid activation function
func sigmoid(x float64) float64 {
	return 1.0 / (1.0 + math.Exp(-x))
}

// tanh activation function
func tanh(x float64) float64 {
	return math.Tanh(x)
}

// dotProduct calculates dot product of two vectors
func dotProduct(a, b []float64) float64 {
	if len(a) != len(b) {
		return 0.0
	}
	
	sum := 0.0
	for i := range a {
		sum += a[i] * b[i]
	}
	return sum
}

// average calculates average of slice
func average(values []float64) float64 {
	if len(values) == 0 {
		return 0.0
	}
	
	sum := 0.0
	for _, v := range values {
		sum += v
	}
	return sum / float64(len(values))
}

func (ml *MLDetection) GetModelStatus() map[string]interface{} {
	return map[string]interface{}{
		"enabled":           ml.config.Enabled,
		"model_type":        ml.config.ModelType,
		"is_training":       ml.isTraining,
		"is_running":        ml.isRunning,
		"observations_count": len(ml.observations),
		"features_count":    len(ml.features),
		"last_training":     time.Now().Format(time.RFC3339),
		"model_loaded":      ml.model != nil,
	}
}

// GetRecentPredictions returns recent predictions
func (ml *MLDetection) GetRecentPredictions(limit int) []MLPrediction {
	// This would return recent predictions from storage
	// Simplified implementation
	return []MLPrediction{}
}

