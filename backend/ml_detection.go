package main

import (
	"encoding/json"
	"fmt"
	"math"
	"time"
)

// SimpleMLModel represents a simple ML model interface
type SimpleMLModel interface {
	Predict(features []float64) (bool, float64)
	Train(features [][]float64, labels []bool)
}

// IsolationForest simple implementation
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
	for i, pred := range predictions {
		if i < len(testLabels) && pred == testLabels[i] {
			correct++
		}
	}

	// Log performance
	// In production, send to monitoring system
}

// GetModelStatus returns current model status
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

